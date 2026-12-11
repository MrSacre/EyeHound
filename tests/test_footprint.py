import os, json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

def node(label, kind, oid, **props):
    return {"label": label, "kind": kind, "objectId": oid, "properties": dict(props, name=label, objectid=oid)}

OBJECTS = [
    # the term only in the domain, first in the graph: they must not take the places of the real matches
    node("BOB2@JDOECORP.LOCAL", "User", "S-1-5-21-3-1101", samaccountname="bob2", email="bob2@jdoecorp.local"),
    node("CAROL@JDOECORP.LOCAL", "User", "S-1-5-21-3-1102", samaccountname="carol", email="carol@jdoecorp.local"),
    node("JDOE@AP.ACME.LOCAL", "User", "S-1-5-21-2-1105", samaccountname="jdoe", displayname="John Doe"),
    node("ADM-JDOE@ACME.LOCAL", "User", "S-1-5-21-1-1500", samaccountname="adm-jdoe"),
    node("JDOE23@ACME.LOCAL", "User", "S-1-5-21-1-1600", samaccountname="jdoe23", displayname="Jane Doe"),
    node("SVC_BACKUP@ACME.LOCAL", "User", "S-1-5-21-1-1700", samaccountname="svc_backup",
         description="Backup service - owner:jdoe"),
    node("SVC_REPORT@ACME.LOCAL", "User", "S-1-5-21-1-1701", samaccountname="svc_report",
         description="owner:jdoe45"),
    node("BOB@ACME.LOCAL", "User", "S-1-5-21-1-1800", email="jdoe.ext@partner.com"),
    node("COMP-JDOE-164.ACME.LOCAL", "Computer", "S-1-5-21-1-3001", samaccountname="COMP-JDOE-164$"),
    node("COMP-JDOE23-01.ACME.LOCAL", "Computer", "S-1-5-21-1-3002"),
    node("COMP-JDOE-456.ACME.LOCAL", "Computer", "S-1-5-21-1-3004"),
    node("COMP-JDOE45-565.ACME.LOCAL", "Computer", "S-1-5-21-1-3005"),
    node("JDOE.ACME.LOCAL", "Computer", "S-1-5-21-1-3006", samaccountname="JDOE$"),
    node("SRV01.ACME.LOCAL", "Computer", "S-1-5-21-1-3003", description=None),
    node("GRP_JDOE_PROJECTS@ACME.LOCAL", "Group", "S-1-5-21-1-4001"),
    node("JDOE@CORP.ONMICROSOFT.COM", "AZUser", "6E0CA66A-6172-4079-841E-A8CC4308A600",
         userprincipalname="jdoe@corp.onmicrosoft.com"),
    node("JDOE TEAM@CORP", "AZGroup", "6E0CA66A-6172-4079-841E-A8CC4308A601", displayname="jdoe team"),
    node("JDOE45-PC@CORP", "AZDevice", "6E0CA66A-6172-4079-841E-A8CC4308A602", displayname="jdoe45-pc"),
    # the term only in the domain or the tenant: not a match ("tom" is in PHANTOM.CORP)
    node("ALICE@JDOECORP.LOCAL", "User", "S-1-5-21-3-1100", samaccountname="alice", email="alice@jdoecorp.local"),
    node("SRV02.JDOE.LOCAL", "Computer", "S-1-5-21-4-1000", samaccountname="SRV02$"),
    node("PHONE@JDOETENANT", "AZDevice", "6E0CA66A-6172-4079-841E-A8CC4308A604"),
    # same first name, another person: displayname is not searched
    node("SSANDERS@CORP.ONMICROSOFT.COM", "AZUser", "6E0CA66A-6172-4079-841E-A8CC4308A603", displayname="Jdoe Sanders"),
    # "@" is allowed in a sAMAccountName: the name is cut at the last @
    node("X@JDOE@ACME.LOCAL", "User", "S-1-5-21-1-1900"),
]
QUERIES = []
STR = r'"((?:[^"\\]|\\.)*)"'
def unq(s): return re.sub(r"\\(.)", r"\1", s)

def top_level_or(where):
    parts, depth, start, inq = [], 0, 0, False
    for i, c in enumerate(where):
        if c == '"' and where[i - 1] != "\\":
            inq = not inq
        elif not inq and c in "()":
            depth += 1 if c == "(" else -1
        elif not inq and depth == 0 and where.startswith(" OR ", i):
            parts.append(where[start:i]); start = i + 4
    return parts + [where[start:]]

def value_of(o, expr):
    if expr == "n.name":
        return o["label"]
    mm = re.match(r"^toLower\(n\.(\w+)\)$", expr)
    assert mm, "unknown expression: " + expr
    return (o["properties"].get(mm.group(1)) or "").lower()

def evaluate(q):
    m = re.match(r"^MATCH \(n:(\w+)\) WHERE (.*) RETURN n LIMIT (\d+)$", q)
    assert m, q
    label, where, limit = m.groups()
    def ok(o, p):
        # the part before the first @, or the whole value when it has several @
        # the plain CONTAINS must come first: split() then only runs on the values that contain the term (speed)
        mm = re.match(r'^\((.+?) CONTAINS %s AND \(head\(split\(\1, "@"\)\) CONTAINS %s OR size\(split\(\1, "@"\)\) > 2\)\)$'
                      % (STR, STR), p)
        if mm:
            v, t = value_of(o, mm.group(1)), unq(mm.group(2))
            assert t == unq(mm.group(3))
            return t in v and (t in v.split("@")[0] or len(v.split("@")) > 2)
        mm = re.match(r'^\(n\.name CONTAINS %s AND head\(split\(n\.name, "\."\)\) CONTAINS %s\)$' % (STR, STR), p)
        if mm:
            t = unq(mm.group(1))
            return t in o["label"] and t in o["label"].split(".")[0]
        mm = re.match(r"^(toLower\(n\.\w+\)) CONTAINS %s$" % STR, p)
        assert mm, "unknown predicate: " + p
        return unq(mm.group(2)) in value_of(o, mm.group(1))
    return [o for o in OBJECTS if o["kind"] == label and any(ok(o, p) for p in top_level_or(where))][:int(limit)]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        found = evaluate(q)
        if not found:
            self.send_response(404); self.end_headers(); return
        out = json.dumps({"data": {"nodes": {str(i): o for i, o in enumerate(found)}, "edges": []}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)

for ident in ["jdoe"]:
    r = eh.footprint(ident)
    print(f"\nfootprint({ident!r}) -> {len(r)}")
    for o in r:
        print(f"  {o['match_type']:8} {o['kind']:8} {o['name']:28} {o['matches'][0]['field']}={o['matches'][0]['value']!r}  ({len(o['matches'])} match)")
expected_tokens = {"COMP-JDOE-456.ACME.LOCAL", "JDOE.ACME.LOCAL", "JDOE@AP.ACME.LOCAL", "ADM-JDOE@ACME.LOCAL", "SVC_BACKUP@ACME.LOCAL", "BOB@ACME.LOCAL",
                   "COMP-JDOE-164.ACME.LOCAL", "GRP_JDOE_PROJECTS@ACME.LOCAL",
                   "JDOE@CORP.ONMICROSOFT.COM", "JDOE TEAM@CORP", "X@JDOE@ACME.LOCAL"}
strict = {o["name"] for o in eh.footprint("jdoe", strict=True)}
assert strict == expected_tokens, strict
fq = eh.footprint("comp-jdoe-164.acme.local", kind="computer")       # a full computer name is matched whole
assert [(o["name"], o["match_type"]) for o in fq] == [("COMP-JDOE-164.ACME.LOCAL", "exact")], fq
assert {o["name"] for o in eh.footprint("jdoe", kind="computer")} == {"COMP-JDOE-164.ACME.LOCAL", "COMP-JDOE23-01.ACME.LOCAL", "COMP-JDOE-456.ACME.LOCAL", "COMP-JDOE45-565.ACME.LOCAL", "JDOE.ACME.LOCAL"}
entra = {o["name"]: (o["kind"], o["match_type"]) for o in eh.footprint("jdoe") if o["kind"].startswith("az")}
print("entra:", entra)
assert entra == {"JDOE@CORP.ONMICROSOFT.COM": ("azuser", "exact"), "JDOE TEAM@CORP": ("azgroup", "word"),
                 "JDOE45-PC@CORP": ("azdevice", "partial")}
assert {o["name"] for o in eh.footprint("jdoe", kind="azuser")} == {"JDOE@CORP.ONMICROSOFT.COM"}
QUERIES.clear(); eh.footprint("jdoe")
assert QUERIES and not any("displayname" in q for q in QUERIES)
print("\nstrict ok, kind ok, entra ok")

for bad in ["jd", "", 'jdoe" OR 1=1 //', "a/b", "x" * 300, "jdoe:1"]:
    try:
        eh.footprint(bad); print("NOT REJECTED", bad)
    except ValueError as e:
        print(f"rejected {bad[:20]!r}: {e}")
print(json.dumps(next(o for o in eh.footprint("jdoe") if o["name"] == "ADM-JDOE@ACME.LOCAL"), indent=2))
assert [o["name"] for o in eh.footprint("CORP\\jdoe@x.local")] == [o["name"] for o in eh.footprint("jdoe")]

# the domain is cut in the query too: objects with the term only in their domain do not fill the limit
real = {"JDOE@AP.ACME.LOCAL", "ADM-JDOE@ACME.LOCAL", "JDOE23@ACME.LOCAL", "SVC_BACKUP@ACME.LOCAL", "SVC_REPORT@ACME.LOCAL",
        "BOB@ACME.LOCAL", "X@JDOE@ACME.LOCAL"}
assert {o["name"] for o in eh.footprint("jdoe", kind="user", limit=len(real))} == real
assert not any("JDOECORP" in o["name"] or "JDOETENANT" in o["name"] for o in eh.footprint("jdoe"))
x = next(o for o in eh.footprint("jdoe") if o["name"] == "X@JDOE@ACME.LOCAL")     # several @: cut at the last one
assert x["matches"] == [{"field": "name", "value": "X@JDOE@ACME.LOCAL", "type": "word"}]
# one best match per object, no duplicate of matches[0]
assert all("match_field" not in o and "match_value" not in o and o["match_type"] == o["matches"][0]["type"]
           for o in eh.footprint("jdoe"))
# order: best match first, then AD before Entra, then by name
kinds = ["user", "computer", "group", "azuser", "azgroup", "azdevice"]
r = eh.footprint("jdoe")
keys = [(["exact", "word", "partial"].index(o["match_type"]), kinds.index(o["kind"]), o["name"]) for o in r]
assert keys == sorted(keys), keys
try:
    eh.footprint("CORP\\jd")
    raise AssertionError("not rejected")
except ValueError as e:
    assert str(e) == "the name part of 'CORP\\\\jd' ('jd') must be 3 to 256 characters", str(e)
