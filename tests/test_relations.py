import os, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

USER = "S-1-5-21-1-1105"
COMP = "S-1-5-21-1-3001"
GROUP = "S-1-5-21-1-512"

def items(prefix, n, kind):
    return [{"objectID": f"{prefix}-{i}", "name": f"{prefix}{i}.ACME.LOCAL", "label": "x",
             "kinds": ["Base", kind] + (["Tag_Tier_Zero"] if i == 0 and kind == "Group" else [])}
            for i in range(n)]

DATA = {
    f"/api/v2/users/{USER}/sessions": items("SRV", 2, "Computer"),
    f"/api/v2/users/{USER}/admin-rights": items("WKS", 3, "Computer"),
    f"/api/v2/users/{USER}/controllers": "graph",
    f"/api/v2/users/{USER}/memberships": items("GRP", 4, "Group"),
    f"/api/v2/computers/{COMP}/sessions": items("JDOE", 1, "User"),
    f"/api/v2/computers/{COMP}/admin-users": items("ADM", 2, "User"),
    f"/api/v2/computers/{COMP}/group-membership": items("GRP", 1, "Group"),
    f"/api/v2/groups/{GROUP}/members": items("U", 450, "User"),
    f"/api/v2/groups/{GROUP}/admin-rights": [],
    f"/api/v2/groups/{GROUP}/controllers": "graph",
}
# a built-in group as 9.3 sends it: ADLocalGroup before Group
DATA[f"/api/v2/users/{USER}/memberships"][1]["kinds"] = ["Base", "ADLocalGroup", "Group"]
CALLS = []
FAIL = {f"/api/v2/computers/{COMP}/controllers"}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        assert self.headers["Signature"] == fake_bh.expected_signature("GET", self.path, self.headers["RequestDate"], b"")
        url = urlparse(self.path); q = parse_qs(url.query); CALLS.append(self.path)
        assert "counts" not in q                                   # no counts call any more
        time.sleep(0.2)
        if url.path in FAIL:
            self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
        if url.path not in DATA:
            self.send_response(404); self.end_headers(); return
        d = DATA[url.path]
        if d == "graph" and q.get("type") != ["graph"]:
            out = {"count": 1, "skip": 0, "limit": 1, "data": [{}]}    # list mode: is there a controller
        elif d == "graph":
            me = {"name": "ME", "objectid": url.path.split("/")[4], "nodetype": "User", "isTierZero": False}
            adm = {"name": "ADM", "objectid": "S-1-5-21-1-9", "nodetype": "User", "isTierZero": False}
            out = {"1": {"data": adm}, "2": {"data": me}, "rel_3": {"id1": "1", "id2": "2", "label": {"text": "GenericAll"}}}
        else:
            skip, limit = int(q["skip"][0]), int(q["limit"][0])
            out = {"count": len(d), "skip": skip, "limit": limit, "data": d[skip:skip + limit]}
        body = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        # Cypher: Tier Zero check of an object whose tier_zero is unknown, synced twins. No result -> 404
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        QUERIES.append(json.loads(body)["query"])
        self.send_response(404); self.end_headers()

QUERIES = []
srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)

def summary(r):
    return {k: (v["count"], v["truncated"], len(v["items"]), (v["error"] or "")[:40]) for k, v in r.items()}

user = {"kind": "user", "objectid": USER}
start = time.perf_counter(); r = eh.relations(user, ["sessions", "admin_rights", "controllables", "controllers", "memberships"]); took = time.perf_counter() - start
print("user  ", summary(r), f"{took:.2f}s for {len(CALLS)} calls")
assert len(CALLS) == 6 and took < 0.55        # every list in parallel, 0.2 s each; controllers: list then graph
assert r["controllables"] == {"count": 0, "truncated": False, "default_group_targets": 0, "items": [], "skipped": None, "error": None}   # fetched (404 = nothing)
assert len(QUERIES) == 1 and "RETURN n" in QUERIES[0]           # tier_zero unknown -> one Cypher check
assert r["sessions"]["items"][0] == {"name": "SRV0.ACME.LOCAL", "objectid": "SRV-0", "kind": "computer", "tier_zero": False}
assert [(i["kind"], i["tier_zero"]) for i in r["memberships"]["items"][:2]] == [("group", True), ("group", False)]
assert {i["kind"] for i in r["memberships"]["items"]} == {"group"}

# a Tier Zero object skips controllables, without any call
CALLS.clear(); QUERIES.clear()
r = eh.relations(dict(user, tier_zero=True), "controllables")
assert r["controllables"] == {"count": None, "truncated": False, "default_group_targets": None, "items": [], "skipped": "tier_zero", "error": None}
assert not CALLS and not QUERIES

CALLS.clear()
r = eh.relations({"kind": "computer", "objectid": COMP}, ["sessions", "admin_users", "controllers", "memberships"])
print("comp  ", summary(r))
assert r["controllers"]["error"] and r["controllers"]["count"] is None
assert r["admin_users"]["count"] == 2

CALLS.clear()
r = eh.relations({"kind": "group", "objectid": GROUP})
print("group ", summary(r), len(CALLS), "calls")
assert r["members"]["count"] == 450 and len(r["members"]["items"]) == 450 and not r["members"]["truncated"]
members_calls = [c for c in CALLS if c.split("?")[0].endswith("/members")]
assert len(members_calls) == 1 and "limit=500" in members_calls[0], members_calls   # one page of PAGE_SIZE
key = [(not i["tier_zero"], i["kind"], i["name"]) for i in r["members"]["items"]]   # a stable order, not BloodHound's
assert key == sorted(key) and key != [(not i["tier_zero"], i["kind"], i["name"]) for i in r["members"]["items"][::-1]]
assert r["admin_rights"] == {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None}

r = eh.relations({"kind": "group", "objectid": GROUP}, "members", limit=100)
print("group limit=100", summary(r))
assert r["members"]["truncated"] and len(r["members"]["items"]) == 100

r = eh.relations(user, "rdp_rights")
print("user rdp_rights (no count, 404 route)", summary(r))

for bad in [({"kind": "ou", "objectid": USER}, None), ({"kind": "user", "objectid": "../../x"}, None),
            (user, "admin_users"), ({"kind": "user"}, None)]:
    try:
        eh.relations(*bad); print("NOT REJECTED", bad)
    except ValueError as e:
        print("rejected:", e)
assert list(eh.relations(user)) == ["sessions", "admin_rights", "memberships", "controllers", "controllables", "synced"]
assert list(eh.relations({"kind": "group", "objectid": GROUP})) == ["members", "admin_rights", "controllers"]
assert eh.relations(user, "controllers")["controllers"]["items"][0]["rights"] == ["GenericAll"]
print("all good")
