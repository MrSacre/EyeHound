import os, json, re, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing
from eyehound import EyeHound

def user(name, oid, display, label="User"):
    return {"label": name, "kind": label, "objectId": oid, "isTierZero": False,
            "properties": {"name": name, "objectid": oid, "displayname": display, "domain": name.split("@")[1]}}

USERS = [
    user("JDOE@CORP.LOCAL", "S-1-5-21-1-1001", "DOE John"),
    user("ADM-JDOE@CORP.LOCAL", "S-1-5-21-1-1002", "DOE John(admin)"),
    user("JDOE2@EMEA.LOCAL", "S-1-5-21-2-1003", "John DOE"),
    user("XYZ@EMEA.LOCAL", "S-1-5-21-2-1004", "DOE  John"),               # same name, other spacing: homonym or twin
    user("JDOEE@EMEA.LOCAL", "S-1-5-21-2-1005", "DOE Johnny"),            # another person, glued letters
    user("JOHN@EMEA.LOCAL", "S-1-5-21-2-1006", "John"),                   # first name only
    user("ADMINISTRATOR@EMEA.LOCAL", "S-1-5-21-2-500", "DOE John"),       # built-in, never
    user("EMPTY@EMEA.LOCAL", "S-1-5-21-2-1007", ""),                      # empty: in every string, never
    user("SMITH@EMEA.LOCAL", "S-1-5-21-2-1008", "John SMITH"),            # another person
]
QUERIES = []
STR = r'"((?:[^"\\]|\\.)*)"'


def unq(s):
    return s.encode().decode("unicode_escape")


def matches(display, q):
    # the two kinds of predicates the lib sends: forward (the name is in theirs) and reverse (theirs is in the name)
    d = display.lower()
    forward = [unq(t) for t in re.findall(r"toLower\(n\.displayname\) CONTAINS " + STR, q)]
    reverse = re.findall(r"\(size\(n\.displayname\) >= (\d+) AND " + STR + r" CONTAINS toLower\(n\.displayname\)\)", q)
    return any(t in d for t in forward) or any(len(display) >= int(n) and d in unq(t) for n, t in reverse)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == signing.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        if "displayname" in q:
            label = re.match(r"MATCH \(n:(\w+)\)", q).group(1)
            hits = [u for u in USERS if u["kind"] == label and matches(u["properties"]["displayname"], q)]
            if not hits:
                return self.send(404)
            return self.send(200, {"data": {"nodes": {str(i): u for i, u in enumerate(hits)}, "edges": []}})
        self.send(404)                                                       # synced query: no twin

srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], signing.TOKEN_ID, signing.TOKEN_KEY, retries=0)
eh.footprint = lambda *a, **k: []                                            # isolate the display name step


def run(seed):
    found = eh.identities(seed)
    for i in found:
        print(f"  {i['name']:26} {i['confidence']:7} {i['reason']:20} {i['evidence']}")
    return {i["name"]: (i["confidence"], i["reason"]) for i in found}


# from the main account: its admin account and the swapped name
print("from DOE John:")
got = run(eh._to_object(USERS[0], "User"))
assert "JDOE@CORP.LOCAL" not in got                                         # the account itself is left out
assert got["ADM-JDOE@CORP.LOCAL"] == ("low", "displayname_variant")
assert got["JDOE2@EMEA.LOCAL"] == ("medium", "same_displayname")           # swapped order
for never in ("JDOEE@EMEA.LOCAL", "JOHN@EMEA.LOCAL", "ADMINISTRATOR@EMEA.LOCAL", "EMPTY@EMEA.LOCAL", "SMITH@EMEA.LOCAL"):
    assert never not in got, never
print("XYZ (double space in AD):", got.get("XYZ@EMEA.LOCAL"))

# from the admin account: back to the main account (the reverse search)
print("from DOE John(admin):")
QUERIES.clear()
got = run(eh._to_object(USERS[1], "User"))
assert got["JDOE@CORP.LOCAL"] == ("low", "displayname_variant")             # "doe john" is in "doe john(admin)"
assert "ADM-JDOE@CORP.LOCAL" not in got
for never in ("JDOEE@EMEA.LOCAL", "JOHN@EMEA.LOCAL", "ADMINISTRATOR@EMEA.LOCAL", "EMPTY@EMEA.LOCAL", "SMITH@EMEA.LOCAL"):
    assert never not in got, never
q = next(q for q in QUERIES if "displayname" in q and "size(" in q)
assert '(size(n.displayname) >= 5 AND "doe john(admin)" CONTAINS toLower(n.displayname))' in q, q

# one-word display name: no search at all
QUERIES.clear()
eh.identities(dict(eh._to_object(USERS[0], "User"), properties={"displayname": "John"}))
assert not any("displayname" in q for q in QUERIES)
# injection in a display name is escaped, both ways
QUERIES.clear()
eh.identities(dict(eh._to_object(USERS[0], "User"), properties={"displayname": 'O"Brien Sean'}))
q = next(q for q in QUERIES if "displayname" in q)
assert 'CONTAINS "o\\"brien sean"' in q and '"o\\"brien sean" CONTAINS toLower' in q, q
print("all good")
