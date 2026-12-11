import os, json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

# identities() chains resolve + footprint + one Cypher for the synced twins.
# resolve and footprint have their own tests: here they are stubbed, only the synced query goes to the fake server.
D = "S-1-5-21-1-"


def account(name, objectid, kind="user", t0=False, **props):
    return {"name": name, "objectid": objectid, "kind": kind, "domain": None if kind == "azuser" else name.split("@")[1],
            "tier_zero": t0, "properties": dict(props, name=name, objectid=objectid)}


def hit(obj, *matches):
    return dict(obj, match_type=matches[0][1],
                matches=[{"field": f, "value": v, "type": t} for f, t, v in matches])


FABIAN = account("FABIAN@PHANTOM.CORP", f"{D}2191", t0=True, email="fabian.r@phantom.com")
T1_FABIAN = account("T1_FABIAN@PHANTOM.CORP", f"{D}2147")
SVC = account("SVC_APP@PHANTOM.CORP", f"{D}3000", description="owner:fabian")
ADMIN = account("FABIAN@GHOST.CORP", "S-1-5-21-2-500")                        # built-in, renamed
FABIAN_EMEA = account("FABIAN@EMEA.CORP", "S-1-5-21-3-1105")
FABIAN_R = account("FABIAN.R@EMEA.CORP", "S-1-5-21-3-1200", email="fabian.r@phantom.com")
FABIAN_R2 = account("FABIAN.R@OTHER.CORP", "S-1-5-21-4-1200")
FABIAN_R_ADM = account("FABIAN.R-ADM@OTHER.CORP", "S-1-5-21-4-1201")
AZ_T1 = account("T1_FABIAN@CORP.ONMICROSOFT.COM", "5512B9ED-F80B-4BBE-9CF8-9C810544D001", "azuser")
AZ_ORPHAN = account("AWONG@CORP.ONMICROSOFT.COM", "5512B9ED-F80B-4BBE-9CF8-9C810544D002", "azuser",
                    onpremid="S-1-5-21-9-1107")
JD = account("JD@PHANTOM.CORP", f"{D}2113", t0=True)

FOOTPRINT = {
    ("fabian", "user"): [hit(FABIAN, ("name", "exact", FABIAN["name"])),
                         hit(FABIAN_EMEA, ("name", "exact", FABIAN_EMEA["name"])),
                         hit(T1_FABIAN, ("name", "word", T1_FABIAN["name"])),
                         hit(SVC, ("description", "word", "owner:fabian")),          # mentioned, not an account of his
                         hit(ADMIN, ("name", "exact", ADMIN["name"]))],
    ("fabian.r", "user"): [hit(FABIAN_R, ("name", "exact", FABIAN_R["name"]), ("email", "exact", "fabian.r@phantom.com")),
                           hit(FABIAN_R2, ("name", "exact", FABIAN_R2["name"])),
                           hit(FABIAN_R_ADM, ("name", "word", FABIAN_R_ADM["name"]))],
    ("tonymontana", "user"): [hit(account("T1_TONYMONTANA@PHANTOM.CORP", f"{D}2148"), ("name", "word", "T1_TONYMONTANA"))],
}
CALLS = []


class Stub(EyeHound):
    def footprint(self, identifier, kind=None, strict=False, limit=200):
        assert strict is True
        CALLS.append(("footprint", identifier, kind))
        return [dict(o) for o in FOOTPRINT.get((identifier, kind), [])]


NODES = {"1": {"label": T1_FABIAN["name"], "kind": "User", "objectId": T1_FABIAN["objectid"], "isTierZero": False},
         "2": {"label": AZ_T1["name"], "kind": "AZUser", "objectId": AZ_T1["objectid"], "isTierZero": False,
               "properties": {"name": AZ_T1["name"]}},
         "3": {"label": JD["name"], "kind": "User", "objectId": JD["objectid"], "isTierZero": True},
         "4": {"label": "JD@CORP.ONMICROSOFT.COM", "kind": "AZUser", "objectId": "5512B9ED-F80B-4BBE-9CF8-9C810544D003",
               "isTierZero": False, "properties": {}}}
EDGES = [{"source": "1", "target": "2", "label": "SyncedToEntraUser"}, {"source": "2", "target": "1", "label": "SyncedToADUser"},
         {"source": "3", "target": "4", "label": "SyncedToEntraUser"}, {"source": "4", "target": "3", "label": "SyncedToADUser"}]


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]
        CALLS.append(("cypher", q))
        m = re.match(r'^MATCH p=\(n\)-\[:SyncedToEntraUser\|SyncedToADUser\]->\(m\) WHERE n\.objectid IN \[(.*)\] RETURN p$', q)
        assert m, "unexpected query: " + q
        ids = set(json.loads("[" + m.group(1) + "]"))
        edges = [e for e in EDGES if NODES[e["source"]]["objectId"] in ids]
        if not edges:
            self.send_response(404); self.end_headers(); return
        used = {k for e in edges for k in (e["source"], e["target"])}
        out = json.dumps({"data": {"nodes": {k: NODES[k] for k in used}, "edges": edges}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = Stub("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)

r = eh.identities(dict(FABIAN, matched_on="short_name"))
for i in r:
    print(f'  {i["confidence"]:8} {i["reason"]:13} {i["kind"]:7} {i["name"]:32} {i["evidence"]}')
assert [(i["name"], i["confidence"], i["reason"]) for i in r] == [   # the account itself is left out
    ("FABIAN.R@EMEA.CORP", "high", "same_email"),          # same email as the input account
    ("FABIAN.R@OTHER.CORP", "medium", "email_login"),      # login = local part of the input's email
    ("FABIAN@EMEA.CORP", "medium", "same_login"),          # same login in another domain
    ("T1_FABIAN@PHANTOM.CORP", "low", "name_variant"),
    ("T1_FABIAN@CORP.ONMICROSOFT.COM", "low", "synced"),   # a twin is never surer than its account
]
assert r[0]["evidence"] == "fabian.r@phantom.com"
assert r[4]["evidence"] == "T1_FABIAN@PHANTOM.CORP" and r[4]["domain"] is None
assert list(r[0]) == ["name", "objectid", "kind", "domain", "tier_zero", "confidence", "reason", "evidence", "collected",
                      "properties"]
assert all(i["collected"] is True for i in r)
# description mentions, built-in accounts and variants of an email local part are left out
assert not {"SVC_APP@PHANTOM.CORP", "FABIAN@GHOST.CORP", "FABIAN.R-ADM@OTHER.CORP"} & {i["name"] for i in r}
assert sum(1 for c in CALLS if c[0] == "cypher") == 1                                  # one synced query for all

# Entra account synced from a domain never collected
r = eh.identities(AZ_ORPHAN)
print("orphan  ", [(i["name"], i["objectid"], i["confidence"], i.get("collected")) for i in r])
assert len(r) == 1 and r[0] == {"name": None, "objectid": "S-1-5-21-9-1107", "kind": "user", "domain": None, "tier_zero": None,
                "confidence": "certain", "reason": "synced", "evidence": "AWONG@CORP.ONMICROSOFT.COM",
                "collected": False, "properties": {}}

# login shorter than 3 characters: no footprint, the synced twin is still found
CALLS.clear()
r = eh.identities(JD)
print("short   ", [(i["name"], i["confidence"]) for i in r])
assert not any(c[0] == "footprint" for c in CALLS)
assert [(i["name"], i["confidence"], i["tier_zero"]) for i in r] == [("JD@CORP.ONMICROSOFT.COM", "certain", False)]

# accounts only, and a valid objectid: bad input never reaches BloodHound
CALLS.clear()
for bad, message in [(dict(T1_FABIAN, kind="computer"), "only user, azuser objects"),
                     (dict(T1_FABIAN, objectid='x" OR 1=1'), "invalid objectid")]:
    try:
        eh.identities(bad)
        raise AssertionError("not rejected")
    except ValueError as e:
        assert message in str(e), e
assert CALLS == []
print("all good")
