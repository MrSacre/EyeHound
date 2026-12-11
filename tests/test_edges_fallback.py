import os, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing
import eyehound
from eyehound import EyeHound, TRAVERSABLE_EDGES

USER = "S-1-5-21-1-1105"
STATE = {"extensions": False, "calls": [], "queries": []}
PATH = {"nodes": {
    "1": {"label": "JDOE@CORP.LOCAL", "kind": "User", "objectId": USER, "isTierZero": False},
    "2": {"label": "SRV01.CORP.LOCAL", "kind": "Computer", "objectId": "S-1-5-21-1-3001", "isTierZero": False},
    "3": {"label": "ADMINISTRATOR@CORP.LOCAL", "kind": "User", "objectId": "S-1-5-21-1-500", "isTierZero": True},
    "4": {"label": "CORP.LOCAL", "kind": "Domain", "objectId": "S-1-5-21-1", "isTierZero": True}},
    "edges": [{"source": "1", "target": "2", "kind": "AdminTo"},
              {"source": "2", "target": "3", "kind": "HasSession", "properties": {"lastseen": "2026-11-20T00:00:00Z"}},
              {"source": "3", "target": "4", "kind": "MemberOf"}]}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def check(self, method, body):
        assert self.headers["Signature"] == signing.expected_signature(method, self.path, self.headers["RequestDate"], body)
    def do_GET(self):
        self.check("GET", b"")
        url = urlparse(self.path); q = parse_qs(url.query); STATE["calls"].append(url.path + ("?" + url.query if url.query else ""))
        if url.path == "/api/v2/extensions-edges":
            if not STATE["extensions"]:
                return self.send(404, {"errors": [{"message": "resource not found"}]})
            return self.send(200, {"data": [{"name": "AdminTo", "is_traversable": True},
                                            {"name": "HasSession", "is_traversable": True},
                                            {"name": "MemberOf", "is_traversable": True},
                                            {"name": "Enroll", "is_traversable": False}]})
        if url.path.startswith(f"/api/v2/users/{USER}/"):
            rel = url.path.rsplit("/", 1)[1]
            if q.get("type") == ["graph"]:
                return self.send(200, {})
            items = [{"objectID": f"S-1-5-21-1-{i}", "name": f"{rel}{i}", "label": "Computer", "kinds": ["Base", "Computer"]} for i in range(3)]
            return self.send(200, {"count": 3, "skip": 0, "limit": 200, "data": items})
        self.send(404, {"errors": []})
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.check("POST", body)
        query = json.loads(body)["query"]; STATE["queries"].append(query)
        if "shortestPath" in query:
            return self.send(200, {"data": PATH})
        if "RETURN n" in query:
            return self.send(200, {"data": {"nodes": {"1": {"label": "JDOE@CORP.LOCAL", "objectId": USER, "isTierZero": False}}, "edges": []}})
        self.send(404)

srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], signing.TOKEN_ID, signing.TOKEN_KEY, retries=0)
user = {"kind": "user", "objectid": USER, "tier_zero": False}

# 1. old BloodHound (9.3): extensions-edges 404 -> built-in list
assert len(TRAVERSABLE_EDGES) == 109 and all(eyehound.EDGE_KIND_RE.match(k) for k in TRAVERSABLE_EDGES)
r = eh.path_to_tier0(user)
q = next(q for q in STATE["queries"] if "shortestPath" in q)
assert "|ADCSESC16|" in q and "|AdminTo|" in q
assert q.count("|") == 108, q.count("|")
assert r["exists"] and [h["edge"] for h in r["path"]["hops"][:-1]] == ["AdminTo", "HasSession"]
assert r["path"]["hops"][-1]["name"] == "ADMINISTRATOR@CORP.LOCAL" and r["path"]["length"] == 2
print("9.3 fallback ok:", r["path"]["length"], "hops, 109 kinds in the query")

# 2. recent BloodHound: the route wins
STATE["queries"].clear(); STATE["extensions"] = True
eh.path_to_tier0(user)
q = next(q for q in STATE["queries"] if "shortestPath" in q)
assert "[:AdminTo|HasSession|MemberOf*1..]" in q, q
print("9.10 route ok:", q[q.index("[:"):q.index("*1..") + 4])

# 3. relations: no counts call any more
STATE["calls"].clear(); STATE["queries"].clear()
r = eh.relations(user)
assert not any(c.startswith(f"/api/v2/users/{USER}?") or c == f"/api/v2/users/{USER}" for c in STATE["calls"]), STATE["calls"]
assert r["sessions"]["count"] == 3 and r["admin_rights"]["count"] == 3 and r["memberships"]["count"] == 3
print("relations ok, calls:", sorted(c.split(USER)[1] for c in STATE["calls"]))

# 4. Tier Zero object: controllables skipped, count None; tier_zero unknown -> one cypher check
r = eh.relations(dict(user, tier_zero=True), "controllables")
assert r["controllables"] == {"count": None, "truncated": False, "default_group_targets": None, "items": [], "skipped": "tier_zero", "error": None}
STATE["queries"].clear()
eh.relations({"kind": "user", "objectid": USER}, "controllables")
assert len(STATE["queries"]) == 1 and "RETURN n" in STATE["queries"][0]
print("tier zero skip ok")
print("all good")
