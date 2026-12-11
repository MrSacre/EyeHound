import os, json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

def node(label, kind, oid, **props):
    return {"label": label, "kind": kind, "kinds": ["Base", kind], "objectId": oid,
            "properties": dict(props, name=label, objectid=oid)}

D = "S-1-5-21-1-"
OBJECTS = [
    node("ACME.LOCAL", "Domain", "S-1-5-21-1", netbios="ACME", domain="ACME.LOCAL"),
    node("AP.ACME.LOCAL", "Domain", "S-1-5-21-2", netbios="APACME", domain="AP.ACME.LOCAL"),
    # another forest with the same NetBIOS name (unique in a forest only)
    node("ACME.PARTNER.COM", "Domain", "S-1-5-21-9", netbios="ACME", domain="ACME.PARTNER.COM"),
    node("JOHN.DOE@ACME.PARTNER.COM", "User", "S-1-5-21-9-1300", domain="ACME.PARTNER.COM"),
    node("JDOE@AP.ACME.LOCAL", "User", "S-1-5-21-2-1105", domain="AP.ACME.LOCAL", inheritancehashes=["x"]),
    node("JDOE@AG.ACME.LOCAL", "User", "S-1-5-21-3-2201", domain="AG.ACME.LOCAL"),
    node("JOHN.DOE@ACME.LOCAL", "User", "S-1-5-21-1-1300", domain="ACME.LOCAL",
         userprincipalname="john.doe@example.com"),
    # mail alerts give an email: the login and the mail domain differ, no UPN
    node("JSMITH@ACME.LOCAL", "User", "S-1-5-21-1-1400", domain="ACME.LOCAL", email="John.Smith@Example.com"),
    node("JSMITH@CORP.ONMICROSOFT.COM", "AZUser", "5512B9ED-F80B-4BBE-9CF8-9C810544D536", email="john.smith@example.com"),
    node("SRV01.AP.ACME.LOCAL", "Computer", "S-1-5-21-2-3001", domain="AP.ACME.LOCAL", samaccountname="SRV01$"),
    node("SRV01.AG.ACME.LOCAL", "Computer", "S-1-5-21-3-3001", domain="AG.ACME.LOCAL", samaccountname="srv01$"),
    # dNSHostName spoofed: BloodHound names the computer after it, the account is MINER$
    node("ADMINISTRATOR", "Computer", "S-1-5-21-1-2222", domain="ACME.LOCAL", samaccountname="Miner$"),
    node("JDOE.ACME.LOCAL", "Computer", "S-1-5-21-1-3002", domain="ACME.LOCAL"),
    dict(node("DOMAIN ADMINS@ACME.LOCAL", "Group", "S-1-5-21-1-512", domain="ACME.LOCAL"), isTierZero=True),
    dict(node("JDOE@CORP.ONMICROSOFT.COM", "AZUser", "5512B9ED-F80B-4BBE-9CF8-9C810544D533"), isTierZero=True),
    node("JDOE TEAM@CORP", "AZGroup", "5512B9ED-F80B-4BBE-9CF8-9C810544D534"),
    node("SRV01@CORP", "AZDevice", "5512B9ED-F80B-4BBE-9CF8-9C810544D535"),
]
QUERIES = []
STR = r'"((?:[^"\\]|\\.)*)"'

def unq(s): return re.sub(r"\\(.)", r"\1", s)

def evaluate(q):
    m = re.match(r"^MATCH \((\w):(\w+)\) WHERE (.*) RETURN \1(?: LIMIT \d+)?$", q)
    assert m, "unexpected query shape: " + q
    var, label, where = m.groups()
    where = where.strip()
    if where.startswith("(") and where.endswith(")"):
        where = where[1:-1]
    preds = re.split(r" OR ", where)
    def ok(o, p):
        props = o["properties"]
        m_in = re.match(r"^%s\.name IN \[(.*)\]$" % var, p)
        if m_in:
            return o["label"] in [unq(v) for v in re.findall(STR, m_in.group(1))]
        for pat, fn in ((r"^%s\.name = %s$" % (var, STR), lambda v: o["label"] == v),
                        (r"^%s\.name STARTS WITH %s$" % (var, STR), lambda v: o["label"].startswith(v)),
                        (r"^%s\.objectid = %s$" % (var, STR), lambda v: o["objectId"] == v),
                        (r"^toLower\(%s\.userprincipalname\) = %s$" % (var, STR),
                         lambda v: (props.get("userprincipalname") or "").lower() == v),
                        (r"^toLower\(%s\.email\) = %s$" % (var, STR),
                         lambda v: (props.get("email") or "").lower() == v),
                        (r"^toUpper\(%s\.samaccountname\) = %s$" % (var, STR),
                         lambda v: (props.get("samaccountname") or "").upper() == v),
                        (r"^toUpper\(%s\.netbios\) = %s$" % (var, STR),
                         lambda v: (props.get("netbios") or "").upper() == v)):
            mm = re.match(pat, p)
            if mm:
                return fn(unq(mm.group(1)))
        raise AssertionError("unknown predicate: " + p)
    return [o for o in OBJECTS if o["kind"] == label and any(ok(o, p) for p in preds)]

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

def names(r): return sorted((x["name"], x["kind"], x["matched_on"]) for x in r)

cases = [
    ("jdoe", None),
    ("jdoe", "user"),
    ("jdoe@ap.acme.local", None),
    ("ACME\\john.doe", None),
    ("APACME\\jdoe", None),
    ("APACME\\SRV01$", None),
    ("john.doe", None),
    ("john.doe@example.com", None),
    ("srv01", None),
    ("SRV01$", None),
    ("srv01.ag.acme.local", None),
    ("Domain Admins@acme.local", None),
    ("S-1-5-21-2-1105", None),
    ("ghost@acme.local", None),
    ("MINER$", None),
]
for ident, kind in cases:
    print("%-26s kind=%-8s -> %s" % (ident, kind, names(eh.resolve(ident, kind))))

r = eh.resolve("jdoe@ap.acme.local")[0]
assert "inheritancehashes" not in r["properties"] and r["domain"] == "AP.ACME.LOCAL" and r["objectid"]
assert r["tier_zero"] is None                                   # field missing on the node
assert eh.resolve("Domain Admins@acme.local")[0]["tier_zero"] is True

# computer account: name first, then samaccountname, without duplicates
assert names(eh.resolve("miner$")) == [("ADMINISTRATOR", "computer", "samaccountname")]
assert names(eh.resolve("SRV01$")) == [("SRV01.AG.ACME.LOCAL", "computer", "short_name"),
                                       ("SRV01.AP.ACME.LOCAL", "computer", "short_name")]
assert names(eh.resolve("miner")) == []                          # no "$": not a computer account
# Entra: bare name, UPN, GUID; never with DOMAIN\name or a computer account
assert names(eh.resolve("jdoe@corp.onmicrosoft.com")) == [("JDOE@CORP.ONMICROSOFT.COM", "azuser", "name")]
assert ("JDOE@CORP.ONMICROSOFT.COM", "azuser", "short_name") in names(eh.resolve("jdoe"))
assert names(eh.resolve("jdoe", kind="azuser")) == [("JDOE@CORP.ONMICROSOFT.COM", "azuser", "short_name")]
assert names(eh.resolve("5512b9ed-f80b-4bbe-9cf8-9c810544d533")) == [("JDOE@CORP.ONMICROSOFT.COM", "azuser", "objectid")]
assert ("SRV01@CORP", "azdevice", "short_name") in names(eh.resolve("srv01"))
assert not any(k.startswith("az") for _, k, _ in names(eh.resolve("SRV01$")))
assert not any(k.startswith("az") for _, k, _ in names(eh.resolve("APACME\\jdoe")))
# DOMAIN\name: every domain with that NetBIOS name (two forests), never a silent pick
assert names(eh.resolve("ACME\\john.doe")) == [("JOHN.DOE@ACME.LOCAL", "user", "netbios"),
                                               ("JOHN.DOE@ACME.PARTNER.COM", "user", "netbios")]
assert names(eh.resolve("APACME\\SRV01$")) == [("SRV01.AP.ACME.LOCAL", "computer", "netbios")]
assert names(eh.resolve("ap.acme.local\\jdoe")) == [("JDOE@AP.ACME.LOCAL", "user", "netbios")]
for bad in ["NOPE\\jdoe", "ACME\\", "\\jdoe"]:
    try:
        eh.resolve(bad)
        raise AssertionError("not rejected: " + bad)
    except ValueError as e:
        assert ("unknown NetBIOS domain NOPE" in str(e)) if bad.startswith("NOPE") else "both parts" in str(e)
# stable order: AD first, then by name inside each kind
r = eh.resolve("jdoe")
assert [o["name"] for o in r if o["kind"] == "user"] == ["JDOE@AG.ACME.LOCAL", "JDOE@AP.ACME.LOCAL"]
az = eh.resolve("jdoe@corp.onmicrosoft.com")[0]
assert az["tier_zero"] is True and az["domain"] is None
kinds = [o["kind"] for o in eh.resolve("jdoe")]
assert kinds.index("user") < kinds.index("azuser")              # AD first

# email: only when the name and the UPN find nothing, AD and Entra users
assert names(eh.resolve("john.smith@example.com")) == [("JSMITH@ACME.LOCAL", "user", "email"),
                                                       ("JSMITH@CORP.ONMICROSOFT.COM", "azuser", "email")]
assert names(eh.resolve("john.smith@example.com", kind="azuser")) == [("JSMITH@CORP.ONMICROSOFT.COM", "azuser", "email")]
assert names(eh.resolve("john.smith@example.com", kind="group")) == []
QUERIES.clear(); eh.resolve("john.doe@example.com")
assert not any("email" in q for q in QUERIES)                   # found by UPN: no email scan

QUERIES.clear(); eh.resolve("miner$", kind="user")
assert not any("samaccountname" in q for q in QUERIES)

print("\ninjection / invalid:")
for bad in ['jdoe" OR 1=1 //', 'x"}) DETACH DELETE n', "a\\b\\c", "a/b", "", "x" * 300, "srv01:445"]:
    try:
        eh.resolve(bad); print("  NOT REJECTED:", bad)
    except ValueError as e:
        print("  rejected %-28r %s" % (bad[:28], e))
try:
    eh.resolve("jdoe", kind="ou")
except ValueError as e:
    print("  rejected kind='ou':", e)
print("\nqueries sent for 'APACME\\\\jdoe':")
QUERIES.clear(); eh.resolve("APACME\\jdoe")
for q in QUERIES: print("  ", q)
