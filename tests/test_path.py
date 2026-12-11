import os, json, re, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import signing as fake_bh
from eyehound import EyeHound

D = "S-1-5-21-1-"
N = {   # nodes as Cypher returns them
    "scott": {"label": "SCOTT@PHANTOM.CORP", "kind": "User", "objectId": f"{D}1001", "isTierZero": False},
    "t2": {"label": "TIER2SUPPORT@PHANTOM.CORP", "kind": "Group", "objectId": f"{D}1002", "isTierZero": False},
    "dc": {"label": "DC01.PHANTOM.CORP", "kind": "Computer", "objectId": f"{D}1000", "isTierZero": True},
    "da": {"label": "DOMAIN ADMINS@PHANTOM.CORP", "kind": "Group", "objectId": f"{D}512", "isTierZero": True},
    "dom": {"label": "PHANTOM.CORP", "kind": "Domain", "objectId": "S-1-5-21-1", "isTierZero": True},
    "du": {"label": "DOMAIN USERS@PHANTOM.CORP", "kind": "Group", "objectId": f"{D}513", "isTierZero": False},
    "fabian": {"label": "T1_FABIAN@PHANTOM.CORP", "kind": "User", "objectId": f"{D}1003", "isTierZero": False},
    "nobody": {"label": "NOBODY@PHANTOM.CORP", "kind": "User", "objectId": f"{D}1004", "isTierZero": False},
    "slow": {"label": "SLOW@PHANTOM.CORP", "kind": "User", "objectId": f"{D}1005", "isTierZero": False},
    "broken": {"label": "BROKEN@PHANTOM.CORP", "kind": "User", "objectId": f"{D}1006", "isTierZero": False},
}
SEEN = "2026-11-18T10:00:00.256741731Z"                 # as BloodHound sends it


def path(*chain):
    # chain: node, edge, node, edge, node... ; edges given in reverse order, as nothing promises their order
    nodes = {str(i): N[name] for i, name in enumerate(chain[::2])}
    edges = []
    for i, edge in enumerate(chain[1::2]):
        kind, collected = edge
        edges.append({"id": str(100 + i), "source": str(i), "target": str(i + 1), "label": kind, "kind": kind,
                      "lastSeen": "2026-11-25T23:00:00Z",
                      "properties": {"lastseen": SEEN} if collected else {"firstseen": "2026-11-01T00:00:00Z"}})
    return {"nodes": nodes, "edges": edges[::-1]}


MEMBER, ADMIN, ESC3, OWNS = ("MemberOf", True), ("AdminTo", False), ("ADCSESC3", False), ("GenericAll", True)
PATHS = {   # (start, filtered) -> path
    (f"{D}1001", False): path("scott", MEMBER, "du", ESC3, "dom"),
    (f"{D}1001", True): path("scott", MEMBER, "t2", ADMIN, "dc", OWNS, "da", OWNS, "dom"),   # continues past DC01
    (f"{D}1003", False): path("fabian", MEMBER, "du", ESC3, "dom"),
    (f"{D}1002", False): path("t2", ADMIN, "dc", OWNS, "dom"),
    (f"{D}513", False): path("du", ESC3, "dom"),
    (f"{D}1005", False): path("slow", MEMBER, "du", ESC3, "dom"),
}
EDGE_KINDS = [{"name": "MemberOf", "is_traversable": True}, {"name": "AdminTo", "is_traversable": True},
              {"name": "GenericAll", "is_traversable": True}, {"name": "ADCSESC3", "is_traversable": True},
              {"name": "Enroll", "is_traversable": False}, {"name": "LocalToComputer", "is_traversable": False},
              {"name": "X]->(m) DETACH DELETE m //", "is_traversable": True}]   # never into the query
QUERIES = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, out):
        if out is None:
            self.send_response(404); self.end_headers(); return
        body = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        assert self.headers["Signature"] == fake_bh.expected_signature("GET", self.path, self.headers["RequestDate"], b"")
        QUERIES.append("GET " + self.path)
        self.reply({"data": EDGE_KINDS} if self.path == "/api/v2/extensions-edges" else None)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == fake_bh.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        m = re.match(r'^MATCH \(n:\w+\) WHERE n\.objectid = "([^"]+)" RETURN n$', q)
        if m:
            found = [n for n in N.values() if n["objectId"] == m.group(1)]
            return self.reply({"data": {"nodes": {"0": found[0]}, "edges": []}} if found else None)
        m = re.match(r'^MATCH p=shortestPath\(\(s:\w+\)-\[:([A-Za-z0-9_|]+)\*1\.\.\]->\(t\)\) WHERE s\.objectid = "([^"]+)" '
                     r'AND \(t:Domain OR t:AZTenant\)( AND none\(x IN nodes\(p\) WHERE .+\))? RETURN p ORDER BY length\(p\) LIMIT 1$', q)
        assert m, "unexpected query: " + q
        assert m.group(1) == "MemberOf|AdminTo|GenericAll|ADCSESC3", m.group(1)
        start, filtered = m.group(2), bool(m.group(3))
        if start == f"{D}1005" and filtered:
            time.sleep(1.5)
        if start == f"{D}1006":
            self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
        found = PATHS.get((start, filtered))
        self.reply({"data": found} if found else None)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound("http://127.0.0.1:%d" % srv.server_address[1], fake_bh.TOKEN_ID, fake_bh.TOKEN_KEY, retries=0)


def names(p):
    return [h["name"] for h in p["hops"]] if p else None


def user(name, **extra):
    return dict({"kind": "user", "objectid": N[name]["objectId"], "tier_zero": False}, **extra)


# shortest path through Domain Users, own path found by the second query, cut at the first Tier Zero (DC01)
QUERIES.clear()
r = eh.path_to_tier0(user("scott"))
print("scott  ", json.dumps(r)[:300])
assert r["exists"] is True and r["error"] is None and r["skipped"] is None
assert list(r) == ["exists", "scope", "path", "default_group_path", "skipped", "error"]                 # every key, every case
last = r["path"]["hops"][-1]
assert last["tier_zero"] is True and last["edge"] is None and last["last_seen"] is None
assert names(r["path"]) == ["SCOTT@PHANTOM.CORP", "TIER2SUPPORT@PHANTOM.CORP", "DC01.PHANTOM.CORP"]
assert r["path"]["length"] == 2
assert r["path"]["hops"][0] == {"name": "SCOTT@PHANTOM.CORP", "objectid": f"{D}1001", "kind": "user", "tier_zero": False,
                                "edge": "MemberOf", "last_seen": "2026-11-18T10:00:00Z"}   # collected edge: its date, to the second
assert r["path"]["hops"][1]["edge"] == "AdminTo" and r["path"]["hops"][1]["last_seen"] is None   # computed edge
assert r["path"]["hops"][2] == {"name": "DC01.PHANTOM.CORP", "objectid": f"{D}1000", "kind": "computer", "tier_zero": True,
                                "edge": None, "last_seen": None}
assert r["default_group_path"]["via"] == "DOMAIN USERS@PHANTOM.CORP" and r["default_group_path"]["length"] == 2
assert r["path"]["text"] == ("SCOTT@PHANTOM.CORP -[MemberOf]-> TIER2SUPPORT@PHANTOM.CORP -[AdminTo]-> "
                             "DC01.PHANTOM.CORP (Tier Zero)"), r["path"]["text"]
assert r["default_group_path"]["text"].startswith("SCOTT@PHANTOM.CORP -[MemberOf]-> DOMAIN USERS@PHANTOM.CORP -[")
filtered = [q for q in QUERIES if "none(" in q]
assert len(filtered) == 1 and all(f'ENDS WITH "{sid}"' in filtered[0] for sid in ["-S-1-1-0", "-513", "-515"])
assert not any("DETACH" in q or "Enroll" in q or "LocalToComputer" in q for q in QUERIES)

# only a path every account has: it exists, but it is not this account's own
r = eh.path_to_tier0(user("fabian"))
print("fabian ", r["exists"], r["path"], r["default_group_path"]["via"])
assert r["exists"] is True and r["path"] is None and r["default_group_path"]["via"] == "DOMAIN USERS@PHANTOM.CORP"

# own path at once: one query, no broad_path
QUERIES.clear()
r = eh.path_to_tier0({"kind": "group", "objectid": f"{D}1002", "tier_zero": False})
print("tier2  ", names(r["path"]), r["default_group_path"])
assert names(r["path"]) == ["TIER2SUPPORT@PHANTOM.CORP", "DC01.PHANTOM.CORP"] and r["default_group_path"] is None
assert sum(1 for q in QUERIES if q.startswith("MATCH p=")) == 1

# no path at all: certain, no second query
QUERIES.clear()
r = eh.path_to_tier0(user("nobody"))
print("nobody ", r)
assert r == {"exists": False, "scope": None, "path": None, "default_group_path": None, "skipped": None, "error": None}
assert sum(1 for q in QUERIES if q.startswith("MATCH p=")) == 1

# Tier Zero object: nothing to search; tier_zero unknown -> one lookup
QUERIES.clear()
assert eh.path_to_tier0({"kind": "computer", "objectid": f"{D}1000", "tier_zero": True})["skipped"] == "tier_zero"
assert QUERIES == []
r = eh.path_to_tier0({"kind": "computer", "objectid": f"{D}1000"})
assert r == {"exists": True, "scope": None, "path": None, "default_group_path": None, "skipped": "tier_zero", "error": None}
assert len(QUERIES) == 1

# a broad group itself: its path is the domain's, no search without itself
QUERIES.clear()
r = eh.path_to_tier0({"kind": "group", "objectid": f"{D}513", "tier_zero": False})
print("du     ", r["skipped"], names(r["default_group_path"]))
assert r["skipped"] == "default_group" and r["exists"] is True and r["path"] is None
assert not any("none(" in q for q in QUERIES)

# own search too slow: unknown, never a false "no path"
r = eh.path_to_tier0(user("slow"), timeout=0.5)
print("slow   ", r["exists"], r["path"], r.get("error"))
assert r["exists"] is True and r["path"] is None and "timeout" in r["error"] and r["default_group_path"]

# first query fails: exists is unknown
r = eh.path_to_tier0(user("broken"))
print("broken ", r)
assert r["exists"] is None and "500" in r["error"]

for bad in [{"kind": "ou", "objectid": f"{D}1"}, {"kind": "user", "objectid": '1" OR 1=1'}]:
    try:
        eh.path_to_tier0(bad); print("NOT REJECTED", bad)
    except ValueError as e:
        print("rejected:", e)
print("all good")
