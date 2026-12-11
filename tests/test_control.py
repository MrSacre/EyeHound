import os, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

D = "S-1-5-21-1-"


def node(name, objectid, nodetype, t0=False):
    return {"name": name, "objectid": objectid, "nodetype": nodetype, "isTierZero": t0,
            "kinds": ["Base", nodetype], "system_tags": None}


def graph(*edges):
    # shaped like ?type=graph on BloodHound CE v9.10: nodes by id, edges as "rel_<id>"
    out, ids = {}, {}
    for source, right, target in edges:
        for n in (source, target):
            if n["objectid"] not in ids:
                ids[n["objectid"]] = str(100 + len(ids))
                out[ids[n["objectid"]]] = {"color": "#fff", "data": n, "label": {"text": n["name"]}}
        rid = 9000 + len(out)
        out[f"rel_{rid}"] = {"id": rid, "id1": ids[source["objectid"]], "id2": ids[target["objectid"]],
                             "label": {"text": right}, "end2": {"arrow": True}}
    return out


JACK = node("JACK@WRAITH.CORP", f"{D}1189", "User", t0=True)
DA = node("DOMAIN ADMINS@WRAITH.CORP", f"{D}512", "Group", t0=True)
ADMINS = node("ADMINISTRATORS@WRAITH.CORP", "WRAITH.CORP-S-1-5-32-544", "Group", t0=True)
EWP = node("EXCHANGE WINDOWS PERMISSIONS@WRAITH.CORP", f"{D}1120", "Group")
EVERYONE = node("EVERYONE@WRAITH.CORP", "WRAITH.CORP-S-1-1-0", "Group")
BOB = node("BOB@WRAITH.CORP", f"{D}1500", "User", t0=True)

TONY = node("TONY@WRAITH.CORP", f"{D}2000", "User")
HELPDESK = node("HELPDESK@WRAITH.CORP", f"{D}2100", "Group")
DOMAIN_USERS = node("DOMAIN USERS@WRAITH.CORP", f"{D}513", "Group")
AUTH_USERS = node("AUTHENTICATED USERS@WRAITH.CORP", "WRAITH.CORP-S-1-5-11", "Group")
DC = node("DC01.WRAITH.CORP", f"{D}1000", "Computer", t0=True)
SRV = node("SRV01.WRAITH.CORP", f"{D}3000", "Computer")
GRP = node("APP OWNERS@WRAITH.CORP", f"{D}3100", "Group")
TPL1 = node("USER@WRAITH.CORP", "A1B2C3D4-0000-0000-0000-000000000001", "CertTemplate")
TPL2 = node("EFS@WRAITH.CORP", "A1B2C3D4-0000-0000-0000-000000000002", "CertTemplate")
TPL3 = node("CLIENTAUTH@WRAITH.CORP", "A1B2C3D4-0000-0000-0000-000000000003", "CertTemplate")

GRAPHS = {
    f"users/{D}1189/controllers": graph(
        (DA, "GenericAll", JACK), (DA, "Owns", JACK), (ADMINS, "WriteDacl", JACK), (ADMINS, "WriteOwner", JACK),
        (EWP, "ForceChangePassword", JACK), (EWP, "WriteDacl", JACK), (EVERYONE, "GenericWrite", JACK),
        (BOB, "MemberOf", DA)),                                 # membership chains are in the graph too
    f"users/{D}2000/controllables": graph(
        (TONY, "MemberOf", HELPDESK), (TONY, "MemberOf", DOMAIN_USERS), (DOMAIN_USERS, "MemberOf", AUTH_USERS),
        (TONY, "GenericAll", SRV), (HELPDESK, "GenericWrite", SRV), (HELPDESK, "AddMember", GRP),
        (HELPDESK, "GenericAll", DC), (DOMAIN_USERS, "Enroll", TPL1), (AUTH_USERS, "Enroll", TPL1),
        (AUTH_USERS, "Enroll", TPL2), (DOMAIN_USERS, "Enroll", TPL3), (TONY, "Enroll", TPL3)),
    f"users/{D}2000/controllers": graph((DA, "GenericAll", TONY)),
}
CRASH = {f"users/{D}5000/controllers"}
TIER_ZERO = {f"{D}1189"}      # answered by the Cypher check of an object whose tier_zero is unknown
CALLS, QUERIES = [], []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        assert self.headers["Signature"] == fake_bh.expected_signature("GET", self.path, self.headers["RequestDate"], b"")
        url = urlparse(self.path)
        path, q = url.path[len("/api/v2/"):], parse_qs(url.query)
        CALLS.append(path)
        assert "counts" not in q
        if path in CRASH:
            # BloodHound 9.10.1 crashes on graph mode for an object with no inbound ACL / MemberOf edge
            assert q.get("type") != ["graph"], "graph mode on an object with no controller"
            out = {"count": 0, "limit": 1, "skip": 0, "data": []}
        elif path in GRAPHS and q.get("type") != ["graph"]:
            assert path.endswith("/controllers")                # list mode, only to check there is a controller
            out = {"count": 1, "limit": 1, "skip": 0, "data": [{}]}
        elif path in GRAPHS:
            assert "skip" not in q                              # graph mode ignores skip / limit
            out = GRAPHS[path]
        else:
            self.send_response(404); self.end_headers(); return
        body = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)


    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        query = json.loads(body)["query"]
        QUERIES.append(query)
        objectid = next((oid for oid in TIER_ZERO if f'"{oid}"' in query), None)
        if objectid is None:
            self.send_response(404); self.end_headers(); return
        out = json.dumps({"data": {"nodes": {"1": {"label": "JACK", "objectId": objectid, "isTierZero": True}}, "edges": []}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)

# controllers: Tier Zero holders are counted only, large default groups stay visible and come first
CALLS.clear()
r = eh.relations({"kind": "user", "objectid": f"{D}1189"}, ["controllers", "controllables"])
print("jack     ", json.dumps(r))
assert r["controllers"] == {"count": 2, "truncated": False, "tier_zero_holders": 2, "skipped": None, "error": None, "items": [
    {"name": "EVERYONE@WRAITH.CORP", "objectid": "WRAITH.CORP-S-1-1-0", "kind": "group", "tier_zero": False,
     "default_group": True, "rights": ["GenericWrite"]},
    {"name": "EXCHANGE WINDOWS PERMISSIONS@WRAITH.CORP", "objectid": f"{D}1120", "kind": "group", "tier_zero": False,
     "default_group": False, "rights": ["ForceChangePassword", "WriteDacl"]}]}
# a Tier Zero object controls everything: skipped, no graph call (Tier Zero found by the Cypher check)
assert r["controllables"] == {"count": None, "truncated": False, "default_group_targets": None, "items": [], "skipped": "tier_zero", "error": None}
assert list(r["controllers"]) == ["count", "truncated", "tier_zero_holders", "items", "skipped", "error"]
assert f"users/{D}1189/controllables" not in CALLS

# controllables: large default groups counted apart, Tier Zero targets first, every holder in via
r = eh.relations({"kind": "user", "objectid": f"{D}2000"}, ["controllables", "controllers"])
c = r["controllables"]
print("tony     ", [(i["name"], i["rights"], i["via"]) for i in c["items"]], "default_group_targets", c["default_group_targets"])
assert c["count"] == 4 and c["default_group_targets"] == 2 and not c["truncated"]   # TPL1, TPL2 only through large default groups
assert [i["name"] for i in c["items"]] == ["DC01.WRAITH.CORP", "CLIENTAUTH@WRAITH.CORP", "SRV01.WRAITH.CORP",
                                         "APP OWNERS@WRAITH.CORP"]
assert c["items"][0]["tier_zero"] is True and c["items"][0]["via"] == ["HELPDESK@WRAITH.CORP"]
assert c["items"][1] == {"name": "CLIENTAUTH@WRAITH.CORP", "objectid": TPL3["objectid"], "kind": "certtemplate",
                         "tier_zero": False, "rights": ["Enroll"], "via": ["TONY@WRAITH.CORP"]}
assert c["items"][2]["rights"] == ["GenericAll", "GenericWrite"]
assert c["items"][2]["via"] == ["TONY@WRAITH.CORP", "HELPDESK@WRAITH.CORP"]
assert r["controllers"] == {"count": 0, "truncated": False, "tier_zero_holders": 1, "items": [], "skipped": None, "error": None}

r = eh.relations({"kind": "user", "objectid": f"{D}2000"}, "controllables", limit=1)
assert r["controllables"]["count"] == 4 and r["controllables"]["truncated"] and len(r["controllables"]["items"]) == 1

# the tier_zero of a resolve result is used as is: no Cypher check
CALLS.clear(); QUERIES.clear()
r = eh.relations({"kind": "user", "objectid": f"{D}2000", "tier_zero": True}, "controllables")
print("tony T0  ", r["controllables"])
assert r["controllables"]["skipped"] == "tier_zero" and r["controllables"]["count"] is None and not QUERIES
assert f"users/{D}2000/controllables" not in CALLS

# no graph: nothing, no crash
r = eh.relations({"kind": "computer", "objectid": f"{D}4040"}, ["controllers", "controllables"])
print("unknown  ", r)
assert r["controllers"] == {"count": 0, "truncated": False, "tier_zero_holders": 0, "items": [], "skipped": None, "error": None}
assert r["controllables"]["count"] == 0
# no controller in list mode: the graph mode (which crashes BloodHound there) is never called
r = eh.relations({"kind": "user", "objectid": f"{D}5000", "tier_zero": False}, "controllers")
assert r["controllers"] == {"count": 0, "truncated": False, "tier_zero_holders": 0, "items": [], "skipped": None, "error": None}
print("all good")
