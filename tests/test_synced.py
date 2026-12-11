import os, json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

AD = "S-1-5-21-1-2203"
AZ = "5512B9ED-F80B-4BBE-9CF8-9C810544D533"
ORPHAN = "5512B9ED-F80B-4BBE-9CF8-9C810544D534"       # synced from a domain BloodHound never collected
CLOUD = "5512B9ED-F80B-4BBE-9CF8-9C810544D535"        # cloud-only account

NODES = {
    AD: {"label": "STEPHEN@PHANTOM.CORP", "kind": "User", "kinds": ["Base", "User"], "objectId": AD,
         "isTierZero": False},
    AZ: {"label": "STEPHEN@CORP.ONMICROSOFT.COM", "kind": "AZUser", "kinds": ["AZUser", "AZBase", "Tag_Tier_Zero"],
         "objectId": AZ, "isTierZero": True},
    ORPHAN: {"label": "AWONG@CORP.ONMICROSOFT.COM", "kind": "AZUser", "kinds": ["AZUser", "AZBase"],
             "objectId": ORPHAN, "properties": {"onpremid": "S-1-5-21-9-1107"}},
    CLOUD: {"label": "SSANDERS@CORP.ONMICROSOFT.COM", "kind": "AZUser", "kinds": ["AZUser", "AZBase"],
            "objectId": CLOUD, "properties": {"onpremid": ""}},
}
EDGES = {("User", "SyncedToEntraUser", AD): AZ, ("AZUser", "SyncedToADUser", AZ): AD}
QUERIES = []


def evaluate(q):
    m = re.match(r'^MATCH \(n:(\w+)\)-\[:(\w+)\]->\(m:\w+\) WHERE n\.objectid = "([^"]+)" RETURN m LIMIT 100$', q)
    if m:
        target = EDGES.get(m.groups())
        return [NODES[target]] if target else []
    m = re.match(r'^MATCH \(n:AZUser\) WHERE n\.objectid = "([^"]+)" RETURN n$', q)
    assert m, "unexpected query: " + q
    return [NODES[m.group(1)]] if m.group(1) in NODES else []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        found = evaluate(q)
        if not found:
            self.send_response(404); self.end_headers(); return
        out = json.dumps({"data": {"nodes": {str(i): n for i, n in enumerate(found)}, "edges": []}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    def do_GET(self):
        QUERIES.append("GET " + self.path)
        self.send_response(404); self.end_headers()


srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)

# AD -> Entra
r = eh.relations({"kind": "user", "objectid": AD}, "synced")
print("AD -> Entra   ", r["synced"])
assert r["synced"] == {"count": 1, "truncated": False, "items": [
    {"name": "STEPHEN@CORP.ONMICROSOFT.COM", "objectid": AZ, "kind": "azuser", "tier_zero": True, "collected": True}],
    "skipped": None, "error": None}

# Entra -> AD, no AD REST call for an Entra object
QUERIES.clear()
r = eh.relations({"kind": "azuser", "objectid": AZ})
print("Entra -> AD   ", r)
assert list(r) == ["synced"]
assert r["synced"]["items"] == [{"name": "STEPHEN@PHANTOM.CORP", "objectid": AD, "kind": "user", "tier_zero": False,
                                 "collected": True}]
assert not any(q.startswith("GET") for q in QUERIES)

# synced from a domain never collected: the SID comes from the properties, or from one more query
expected = [{"name": None, "objectid": "S-1-5-21-9-1107", "kind": "user", "tier_zero": None, "collected": False}]
r = eh.relations({"kind": "azuser", "objectid": ORPHAN, "properties": {"onpremid": "S-1-5-21-9-1107"}})
print("orphan        ", r["synced"])
assert r["synced"]["items"] == expected and r["synced"]["count"] == 1
QUERIES.clear()
assert eh.relations({"kind": "azuser", "objectid": ORPHAN})["synced"]["items"] == expected
assert len(QUERIES) == 2

# cloud-only: nothing
r = eh.relations({"kind": "azuser", "objectid": CLOUD, "properties": {"onpremid": ""}})
print("cloud-only    ", r["synced"])
assert r["synced"] == {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None}

for bad in [({"kind": "azuser", "objectid": AZ}, "sessions"), ({"kind": "azgroup", "objectid": AZ}, None),
            ({"kind": "computer", "objectid": "S-1-5-21-1-1000"}, "synced")]:
    try:
        eh.relations(*bad); print("NOT REJECTED", bad)
    except ValueError as e:
        print("rejected:", e)
print("all good")
