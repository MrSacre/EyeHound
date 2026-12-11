import os, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing
from eyehound import EyeHound

USER = "S-1-5-21-1-1105"
OWN_SID, OTHER_SID = "S-1-5-21-1", "S-1-5-21-9"

def node(name, kind, oid, t0=False):
    return {"label": name, "kind": kind, "objectId": oid, "isTierZero": t0}

def path(*hops):
    nodes = {str(i): node(*h[:3], t0=h[3] if len(h) > 3 else False) for i, h in enumerate(hops)}
    edges = [{"source": str(i), "target": str(i + 1), "kind": "MemberOf" if i == 0 else "GenericWrite"} for i in range(len(hops) - 1)]
    return {"nodes": nodes, "edges": edges}

ME = ("JDOE@OWN.LOCAL", "User", USER)
DU = ("DOMAIN USERS@OWN.LOCAL", "Group", "S-1-5-21-1-513")
ADM = ("HELPDESK@OWN.LOCAL", "Group", "S-1-5-21-1-1200")
OWN_DOM = ("OWN.LOCAL", "Domain", OWN_SID, True)
OTHER_DOM = ("OTHER.LOCAL", "Domain", OTHER_SID, True)
SCENARIO = {}
QUERIES = []

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self.send(404, {"errors": []})                          # no extensions-edges: 9.3 style
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == signing.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        if SCENARIO.get("error"):
            return self.send(500, {"errors": [{"message": "boom"}]})
        target = "own" if f't.objectid = "{OWN_SID}"' in q or 't.name = "OWN.LOCAL"' in q else "any"
        filtered = "none(x IN nodes(p)" in q
        answer = SCENARIO.get((target, filtered))
        if answer is None:
            return self.send(404)
        self.send(200, {"data": answer})

srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], signing.TOKEN_ID, signing.TOKEN_KEY, retries=0)
user = {"kind": "user", "objectid": USER, "tier_zero": False, "domain": "OWN.LOCAL",
        "properties": {"domainsid": OWN_SID}}

def run(name, scenario, obj=user):
    SCENARIO.clear(); SCENARIO.update(scenario); QUERIES.clear()
    r = eh.path_to_tier0(obj)
    hops = lambda p: " -> ".join(h["name"] for h in p["hops"]) if p else None
    print(f"{name:42} exists={r['exists']!s:5} scope={r.get('scope')!s:10} path={hops(r['path'])} | "
          f"broad={hops(r['default_group_path'])} | {len(QUERIES)} queries" + (" | error" if r.get("error") else ""))
    return r

# A. own domain, direct
r = run("A own domain path", {("own", False): path(ME, ADM, OWN_DOM), ("any", False): path(ME, ADM, OWN_DOM)})
assert r["scope"] == "same_domain" and r["path"]["hops"][-1]["name"] == "OWN.LOCAL" and len(QUERIES) == 1
# B. nothing in own domain, path to another domain
r = run("B other domain only", {("any", False): path(ME, ADM, OTHER_DOM)})
assert r["scope"] == "any_domain" and r["path"]["hops"][-1]["name"] == "OTHER.LOCAL" and len(QUERIES) == 2
# C. own domain only through Domain Users, own path in another domain
r = run("C own domain broad, other domain own", {("own", False): path(ME, DU, OWN_DOM),
                                                 ("any", False): path(ME, DU, OWN_DOM),
                                                 ("any", True): path(ME, ADM, OTHER_DOM)})
assert r["default_group_path"]["via"] == "DOMAIN USERS@OWN.LOCAL" and r["scope"] == "any_domain"
assert r["path"]["hops"][-1]["name"] == "OTHER.LOCAL"
# D. no path anywhere
r = run("D no path", {})
assert r == {"exists": False, "scope": None, "path": None, "default_group_path": None, "skipped": None, "error": None}
assert len(QUERIES) == 2
# E. only a broad path, everywhere
r = run("E broad only", {("own", False): path(ME, DU, OWN_DOM), ("any", False): path(ME, DU, OWN_DOM)})
assert r["exists"] and r["path"] is None and r["default_group_path"] and r["scope"] is None
# F. no domain info: any domain only
r = run("F no domain info", {("any", False): path(ME, ADM, OTHER_DOM)}, {"kind": "user", "objectid": USER, "tier_zero": False})
assert r["scope"] == "any_domain" and len(QUERIES) == 1
# G. domain name only (no domainsid)
r = run("G domain name only", {("own", False): path(ME, ADM, OWN_DOM)}, {"kind": "user", "objectid": USER, "tier_zero": False, "domain": "OWN.LOCAL"})
assert r["scope"] == "same_domain"
# H. a broad group itself
du = {"kind": "group", "objectid": "S-1-5-21-1-513", "tier_zero": False, "domain": "OWN.LOCAL", "properties": {"domainsid": OWN_SID}}
SCENARIO.clear()
r = run("H broad group", {("own", False): path(DU, OWN_DOM)}, du)
assert r["skipped"] == "default_group" and r["exists"]
# I. error never gives a false "no path"
r = run("I error", {"error": True})
assert r["exists"] is None and r["error"]
print("all good")
