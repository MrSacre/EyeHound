import hmac
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .outputs import item_fields


def serve(port, token, data_dir, state, config):
    # read-only pages: the report and a few JSON routes, behind a token (they show the AD's weaknesses)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, code, body, kind="application/json"):
            body = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            in_url = (parse_qs(url.query).get("token") or [""])[0]
            cookie = re.search(r"(?:^|;\s*)eyehound_token=([^;]+)", self.headers.get("Cookie") or "")
            given = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip() or in_url or \
                (cookie.group(1) if cookie else "")
            if not hmac.compare_digest(given.encode(), token.encode()):
                return self.send(401, '{"error": "token required"}')
            if in_url:
                # the token goes to a cookie and leaves the address bar (history, copied links, proxy logs)
                self.send_response(303)
                self.send_header("Set-Cookie", f"eyehound_token={token}; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Location", url.path or "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            page = {"/": "report.html", "/report": "report.html", "/report.html": "report.html"}.get(url.path)
            if page:
                path = os.path.join(data_dir, page)
                if not os.path.exists(path):
                    return self.send(404, '{"error": "no such page (no run yet?)"}')
                with open(path, "rb") as f:
                    return self.send(200, f.read(), "text/html; charset=utf-8")
            if url.path == "/findings.csv":
                path = os.path.join(data_dir, "findings.csv")
                if not os.path.exists(path):
                    return self.send(404, '{"error": "no findings file (no run yet?)"}')
                with open(path, "rb") as f:
                    return self.send(200, f.read(), "text/csv; charset=utf-8")
            if url.path == "/api/runs":
                return self.send(200, json.dumps({"runs": state.runs()}))
            if url.path == "/api/rules":
                last = state.runs(1)
                status = state.rule_runs(last[0]["id"]) if last else {}
                rules = [{k: r.get(k) for k in ("id", "name", "kind", "severity", "category", "origin", "enabled")}
                         | {"last": status.get(rid)} for rid, r in sorted((config.rules or {}).items())]
                return self.send(200, json.dumps({"rules": rules}))
            if url.path.startswith("/api/items/"):
                rid = url.path.split("/")[-1]
                return self.send(200, json.dumps({"rule": rid, "items": [
                    dict(item_fields(v["item"]), first_seen=v["first_seen"]) for v in state.items(rid).values()]}))
            if url.path.startswith("/api/history/"):
                # a rule's count over the last runs (or "exposure": the exposed accounts), of one domain if given
                rid = url.path.split("/")[-1]
                query = parse_qs(url.query)
                env = (query.get("environment") or [None])[0]
                try:
                    limit = min(max(int((query.get("limit") or ["30"])[0]), 1), 1000)
                except ValueError:
                    return self.send(400, '{"error": "limit is a number"}')
                points = state.history("(exposure)" if rid == "exposure" else rid, limit, env)
                return self.send(200, json.dumps({"rule": rid, "environment": env, "points": [
                    {"data_as_of": when, "count": n} for when, n in points]}))
            self.send(404, '{"error": "not found"}')

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
