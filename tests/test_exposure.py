import json, os, re, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scanner")]
import signing
from eyehound import EyeHound
from eyehound_scanner.config import Config, check_global
from eyehound_scanner.exposure import Exposure, qualify
from eyehound_scanner.state import State
from eyehound_scanner.scan import Scanner
from eyehound_scanner import report

# The exposure against a fake BloodHound that answers the walk's literal queries from
# a small graph: CORP.LOCAL (10 enabled principals outside Tier Zero) and EMEA.LOCAL (25).
D, E = "S-1-5-21-1-", "S-1-5-21-2-"
import datetime
NOW = datetime.datetime.now(datetime.timezone.utc)
# edges seen at the last collection (a day ago) or long ago; nodes 2 days ago (EMEA: 80, no longer collected)
FRESH = (NOW - datetime.timedelta(days=1)).strftime("%Y-%m-%dT05:00:00.123456789Z")
OLD = (NOW - datetime.timedelta(days=30)).strftime("%Y-%m-%dT05:00:00.123456789Z")
NODES, EDGES = {}, []
SEEN = {"EMEA.LOCAL": (NOW - datetime.timedelta(days=80)).strftime("%Y-%m-%dT%H:%M:%S.1Z")}   # no longer collected


def node(oid, name, kind, domain="CORP.LOCAL", enabled=True, t0=False):
    NODES[oid] = {"name": name, "kind": kind, "domain": domain, "enabled": enabled, "t0": t0,
                  "lastseen": SEEN.get(domain, (NOW - datetime.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.1Z"))}


def edge(src, kind, dst, lastseen=FRESH):
    EDGES.append((src, kind, dst, lastseen))


node("CORP", "CORP.LOCAL", "Domain", t0=True, enabled=None)
node(D + "500", "DA@CORP.LOCAL", "User", t0=True)
node(D + "513", "DOMAIN USERS@CORP.LOCAL", "Group", enabled=None)
node(D + "1101", "HELPDESK@CORP.LOCAL", "User")                  # holder: GenericAll on DA
node(D + "1200", "HD-GROUP@CORP.LOCAL", "Group", enabled=None)
node(D + "1001", "U1@CORP.LOCAL", "User")                        # member of HD-GROUP, which controls HELPDESK
node(D + "1002", "U2@CORP.LOCAL", "User")                        # admin of C1, where HELPDESK has a session
node(D + "1003", "U3@CORP.LOCAL", "User", enabled=False)         # disabled: walked, not counted
node(D + "2001", "C1.CORP.LOCAL", "Computer")
node(D + "2002", "C2.CORP.LOCAL", "Computer")                    # an old session only: left out
for i in range(4, 9):
    node(D + str(1000 + i), f"U{i}@CORP.LOCAL", "User")         # 10 principals in CORP: HELPDESK U1 U2 U4-U8 C1 C2
node("STUB-1", "STUB-1", "Base", domain=None, enabled=None)      # a SID known only by reference
node(D + "501", "ADM2@CORP.LOCAL", "User", t0=True)
edge(D + "1101", "GenericAll", D + "500")
edge(D + "513", "ADCSESC1", "CORP")
edge(D + "1001", "MemberOf", D + "1200")
edge(D + "1003", "MemberOf", D + "1200")
edge(D + "1200", "GenericAll", D + "1101")
edge(D + "2001", "HasSession", D + "1101")
edge(D + "2002", "HasSession", D + "1101", OLD)
edge(D + "1002", "AdminTo", D + "2001")
edge("STUB-1", "GenericAll", D + "1101")
edge(D + "501", "GenericAll", D + "1101")                         # Tier Zero: the walk stops there
node("EMEA", "EMEA.LOCAL", "Domain", domain="EMEA.LOCAL", t0=True, enabled=None)
node(E + "500", "DA@EMEA.LOCAL", "User", domain="EMEA.LOCAL", t0=True)
for i in range(1, 26):
    node(E + str(1000 + i), f"E{i}@EMEA.LOCAL", "User", domain="EMEA.LOCAL")
edge(E + "1001", "WriteDacl", E + "500")                          # holder E1, nobody upstream: 1 / 25 = 4 %
A = "S-1-5-21-3-"                                                 # APAC.LOCAL: two holders behind one group (top fixes)
node("APAC", "APAC.LOCAL", "Domain", domain="APAC.LOCAL", t0=True, enabled=None)
node(A + "500", "DA@APAC.LOCAL", "User", domain="APAC.LOCAL", t0=True)
node(A + "1200", "HUB@APAC.LOCAL", "Group", domain="APAC.LOCAL", enabled=None)
for i in range(1, 6):
    node(A + str(1000 + i), f"A{i}@APAC.LOCAL", "User", domain="APAC.LOCAL")
edge(A + "1001", "GenericAll", A + "500")
edge(A + "1002", "WriteDacl", A + "500")
edge(A + "1200", "GenericAll", A + "1001")
edge(A + "1200", "GenericAll", A + "1002")
for i in range(3, 6):
    edge(A + str(1000 + i), "MemberOf", A + "1200")
QUERIES = []
FORESTS = []                # (domain, domain) pairs in one forest (SameForestTrust)


def literals(rows):
    return [{"key": k, "value": v} for row in rows for k, v in row.items()]


def principal(n):
    return n["kind"] in ("User", "Computer") and not n["t0"] and n["enabled"] is True


def graph_node(oid):
    n = NODES[oid]
    return {"label": n["name"], "kind": n["kind"], "objectId": oid, "isTierZero": n["t0"]}


class BH(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v2/datapipe/status":
            return self.send(200, {"data": {"last_complete_analysis_at": AS_OF[0]}})
        if self.path == "/api/v2/available-domains":
            return self.send(200, {"data": [{"type": "active-directory", "name": n, "id": n, "collected": True}
                                            for n in ("CORP.LOCAL", "EMEA.LOCAL", "APAC.LOCAL")]})
        if self.path == "/api/version":
            return self.send(200, {"data": {"server_version": "v9.3.0"}})
        self.send(404)

    def answer(self, rows):
        return self.send(200, {"data": {"nodes": {}, "edges": [], "literals": literals(rows)}}) if rows else self.send(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == signing.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]
        QUERIES.append(q)
        if "(a:Domain)-[:SameForestTrust]-(b:Domain)" in q:
            return self.answer([{"a": a, "b": b} for x, y in FORESTS for a, b in ((x, y), (y, x))])
        if "// expo" in q:                     # the rule: every edge into Tier Zero from outside it
            found = [e for e in EDGES if NODES[e[2]]["t0"] and not NODES[e[0]]["t0"] and e[1] != "MemberOf"]
            ids = sorted({x for e in found for x in (e[0], e[2])})
            return self.send(200, {"data": {"nodes": {str(i): graph_node(x) for i, x in enumerate(ids)},
                                            "edges": [{"source": str(ids.index(e[0])), "target": str(ids.index(e[2])),
                                                       "kind": e[1]} for e in found]}})
        if "AS day, count(n) AS count" in q:  # the denominator per day of lastseen (freshness on)
            found = {}
            for n in NODES.values():
                if principal(n):
                    k = (n["domain"], n["lastseen"][:10])
                    found[k] = found.get(k, 0) + 1
            return self.answer([{"environment": d, "day": day, "count": c} for (d, day), c in found.items()])
        if "[r:LocalToComputer]->(c:Computer) RETURN c.domain" in q:   # each domain's newest local group read
            newest = {}
            for s, k, d, seen in EDGES:
                if k == "LocalToComputer":
                    newest[NODES[d]["domain"]] = max(newest.get(NODES[d]["domain"], ""), seen)
            return self.answer([{"environment": d, "newest": t} for d, t in newest.items()])
        if "WITH c, max(r.lastseen) AS seen" in q:  # computers' newest local group read
            ids = set(json.loads("[" + re.search(r"objectid IN \[(.*?)\]", q).group(1) + "]"))
            seen = {}
            for s, k, d, t in EDGES:
                if k == "LocalToComputer" and d in ids:
                    seen[d] = max(seen.get(d, ""), t)
            return self.answer([{"v": f"{c}|{NODES[c]['domain']}|{t}"} for c, t in seen.items()])
        m = re.match(r"MATCH \(s\)-\[r:([\w|]+)\]->\(t\) WHERE s.objectid IN \[(.*?)\] AND t.objectid IN \[(.*?)\]", q)
        if m:                                  # dates of the edges an item rule found
            kinds, src, dst = m.group(1).split("|"), set(json.loads("[" + m.group(2) + "]")), set(json.loads("[" + m.group(3) + "]"))
            return self.answer([{"v": f"{s}|{k}|{d}|{seen}"} for s, k, d, seen in EDGES
                                if k in kinds and s in src and d in dst])
        if 'coalesce(n.domain, n.tenantid, "") + "|" + coalesce(toString(n.lastseen), "") AS v' in q \
                and "n.enabled" not in q:      # dates of the nodes an item rule found
            ids = set(json.loads("[" + re.search(r"objectid IN \[(.*?)\]", q).group(1) + "]"))
            return self.answer([{"v": f"{x}|{NODES[x]['domain'] or ''}|{NODES[x]['lastseen']}"} for x in ids if x in NODES])
        if "AS environment, count(n) AS count" in q:
            totals = {}
            for n in NODES.values():
                if principal(n):
                    totals[n["domain"]] = totals.get(n["domain"], 0) + 1
            return self.answer([{"environment": d, "count": c} for d, c in totals.items()])
        if "max(n.lastseen) AS newest" in q:   # each domain's newest object
            newest = {}
            for n in NODES.values():
                if n["kind"] in ("User", "Computer", "Group") and n["domain"]:
                    newest[n["domain"]] = max(newest.get(n["domain"], ""), n["lastseen"])
            return self.answer([{"environment": d, "newest": t} for d, t in newest.items()])
        if "max(r.lastseen) AS newest" in q:
            newest = {}
            for s, k, d, seen in EDGES:
                if k == "HasSession":
                    dom = NODES[s]["domain"]
                    newest[dom] = max(newest.get(dom, ""), seen)
            return self.answer([{"environment": d, "newest": t} for d, t in newest.items()])
        ids = set(json.loads("[" + re.search(r"objectid IN \[(.*?)\]", q).group(1) + "]"))
        if q.startswith("MATCH (n)-[r:HasSession]->(m)"):
            return self.answer([{"v": f"{s}|{d}|{NODES[s]['domain'] or ''}|{seen}"} for s, k, d, seen in EDGES
                                if k == "HasSession" and d in ids and not NODES[s]["t0"] and NODES[d]["enabled"] is not False])
        m = re.match(r"MATCH \(n\)-\[r:([^\]]+)\]->\(m\)", q)
        if m:
            kinds = set(m.group(1).split("|"))
            assert "HasSession" not in kinds and "type(r)" in q
            dates = "toString(r.lastseen)" in q        # freshness on: the edge's and n's dates, m's domain
            return self.answer([{"v": f"{s}|{d}|{NODES[s]['domain'] or ''}|{k}"
                                      + (f"|{seen}|{NODES[s]['lastseen']}|{NODES[d]['domain'] or ''}" if dates else "")}
                                for s, k, d, seen in EDGES if k in kinds and d in ids and not NODES[s]["t0"]])
        if q.endswith("RETURN n"):             # the top fixes' names and kinds (a graph answer)
            return self.send(200, {"data": {"nodes": {str(i): graph_node(x) for i, x in enumerate(sorted(ids))
                                                      if x in NODES}, "edges": []}})
        if "n.enabled = true" in q:            # principals among ids
            dates = "toString(n.lastseen)" in q
            return self.answer([{"v": f"{x}|{NODES[x]['domain']}" + (f"|{NODES[x]['lastseen']}" if dates else "")}
                                for x in ids if x in NODES and principal(NODES[x])])
        if 'coalesce(n.domain, "") AS v' in q:  # domains of large default groups
            return self.answer([{"v": f"{x}|{NODES[x]['domain'] or ''}"} for x in ids if x in NODES])
        self.send(400, {"errors": [{"message": "unexpected query " + q}]})


srv = ThreadingHTTPServer(("127.0.0.1", 0), BH)
threading.Thread(target=srv.serve_forever, daemon=True).start()
eh = EyeHound(f"http://127.0.0.1:{srv.server_address[1]}", signing.TOKEN_ID, signing.TOKEN_KEY, retries=0)
AS_OF = ["2026-12-01T08:00:00Z"]
EDGE_KINDS = ["GenericAll", "WriteDacl", "AdminTo", "HasSession", "MemberOf", "ADCSESC1"]
# the scale the tests were written with (critical 50 %, high 5 %, never under moderate); the default scale is below
CONF = {"enabled": True, "critical": 50, "high": 5, "moderate": 5, "minimum": "moderate", "session_max_age": 7,
        "timeout": 600}
name = str.upper

# --- the walk alone
r = Exposure(eh, CONF, EDGE_KINDS, name).measure([D + "1101", D + "513", E + "1001"])
assert r["mode"] == "holders" and not r["partial"], r
assert r["by_environment"]["CORP.LOCAL"] == {"principals": 10, "of": 10, "percent": 100.0}     # Domain Users: all
assert r["by_environment"]["EMEA.LOCAL"] == {"principals": 1, "of": 25, "percent": 4.0}
helpdesk = r["holders"][D + "1101"]
assert helpdesk["by_environment"] == {"CORP.LOCAL": 4}, helpdesk     # itself, U1 (group), C1 (session), U2 (admin of C1)
assert helpdesk["direct_controllers"] == 3                           # HD-GROUP, C1, the stub (not C2: old session)
assert r["holders"][D + "513"]["by_environment"] == {"CORP.LOCAL": 10}
assert r["sessions_left_out"] == 1 and r["session_max_age"] == 7
assert not any("lastseen) >=" in q for q in QUERIES)                  # freshness filtered in Python, never in Cypher
before = len(QUERIES)
every = Exposure(eh, dict(CONF, session_max_age=0), EDGE_KINDS, name).measure([D + "1101"])
assert every["holders"][D + "1101"]["by_environment"] == {"CORP.LOCAL": 5} and every["sessions_left_out"] == 0
assert not any("max(r.lastseen)" in q for q in QUERIES[before:])       # 0: no cutoff asked
cut = Exposure(eh, dict(CONF, timeout=0), EDGE_KINDS, name).measure([D + "1101"])
assert cut["mode"] == "plain" and cut["partial"] and cut["holders"] == {}
assert [qualify(p, CONF) for p in (0, 4.9, 5, 49.9, 50, 100)] == ["moderate"] * 2 + ["high"] * 2 + ["critical"] * 2
assert qualify(1, dict(CONF, minimum="high")) == "high"
from eyehound_scanner.config import EXPOSURE_DEFAULTS
assert [qualify(p, EXPOSURE_DEFAULTS) for p in (0, 39.9, 40, 79.9, 80, 94.9, 95, 100)] == \
    ["low"] * 2 + ["moderate"] * 2 + ["high"] * 2 + ["critical"] * 2          # the default scale
# top fixes: HUB is on every path of A3-A5 to both holders: cutting it cuts 3 of the 5, more than any holder
fixes = Exposure(eh, CONF, EDGE_KINDS, name).measure([A + "1001", A + "1002"])["top_fixes"]
assert fixes["total"] == 5 and fixes["dominators"] == 3 and fixes["coverage"] == {"50": 1, "80": 2, "90": 3}, fixes
hub = fixes["objects"][0]
assert hub["name"] == "HUB@APAC.LOCAL" and hub["principals"] == 3 and not hub["holder"], hub
assert hub["percent"] == 60.0 and hub["rights"] == {"GenericAll": 2} and hub["environment"] == "APAC.LOCAL"
assert [o["holder"] for o in fixes["objects"]] == [False, True, True] and fixes["objects"][2]["cumulative"] == 100.0

# the {{fresh_session}} of rules: each domain's own window (7 days before its newest session), "true" with 0; a
# domain collected long ago must not let old sessions of the others through
from eyehound_scanner.exposure import fresh_session
from eyehound_scanner.rules import render
cond = fresh_session(eh, 7)
assert fresh_session(eh, 0) == "true"
week_before = (NOW - datetime.timedelta(days=8)).strftime("%Y-%m-%dT05:00:00")
assert cond == f'((s.domain = "CORP.LOCAL" AND toString(r.lastseen) >= "{week_before}"))'


class TwoDomains:
    # one domain's newest session from October, another one stopped in September
    def post(self, path, body, allow_404=False):
        cells = [{"key": "environment", "value": "CHILD.CORP.LOCAL"}, {"key": "newest", "value": "2026-10-19T04:10:00Z"},
                 {"key": "environment", "value": "OLD.LOCAL"}, {"key": "newest", "value": "2026-09-14T02:23:00Z"},
                 {"key": "environment", "value": None}, {"key": "newest", "value": "2026-12-01T00:00:00Z"}]
        return {"data": {"literals": cells}}


two = fresh_session(TwoDomains(), 7)
assert two == ('((s.domain = "CHILD.CORP.LOCAL" AND toString(r.lastseen) >= "2026-10-12T04:10:00") OR '
               '(s.domain = "OLD.LOCAL" AND toString(r.lastseen) >= "2026-09-07T02:23:00"))'), two
# a session of 2026-09-14 passes in OLD.LOCAL only, not on a computer of CHILD.CORP.LOCAL
sessions_rule = __import__("yaml").safe_load(open(os.path.join(ROOT, "scanner", "rules", "ad", "tier-zero-sessions.yaml")))
assert "AND " + cond + "\n" in render(sessions_rule, {"max_items": 5, "fresh_session": cond})

# --- settings
assert not check_global({"exposure": {"critical": 90, "session_max_age": 3}})
problems = check_global({"exposure": {"critical": 120, "high": "x", "minimum": "huge", "session_max_age": -1,
                                      "timeout": 0, "sesion_max_age": 3, "enabled": "yes"}})
for text in ("critical must be a percentage", "high must be a percentage", "minimum must be one of",
             "session_max_age must be a whole number", "timeout must be a whole number", "did you mean 'session_max_age'",
             "enabled must be true or false"):
    assert any(text in p for p in problems), (text, problems)
assert any("the thresholds must go up" in p for p in check_global({"exposure": {"high": 99}}))
assert any("the thresholds must go up" in p for p in check_global({"exposure": {"moderate": 90}}))
assert any("moderate must be a percentage" in p for p in check_global({"exposure": {"moderate": -1}}))
assert any("stale_domain_days" in p for p in check_global({"stale_domain_days": -1})) and not check_global({"stale_domain_days": 0})
# report.trends: rule ids (or exposure), at most 8; an unknown id is a warning, not an error
assert not check_global({"report": {"trends": ["exposure", "custom-expired-passwords"]}})
assert any("at most 8" in p for p in check_global({"report": {"trends": [f"r{i}" for i in range(9)]}}))
assert any("list of rule ids" in p for p in check_global({"report": {"trends": "exposure"}}))
assert any("unknown key" in p for p in check_global({"report": {"curves": []}}))
from eyehound_scanner.config import resolve as resolve_config
st, _, probs, warns = resolve_config({"r1": {"id": "r1", "name": "R1", "kind": "posture", "severity": "low",
                                             "category": "x", "description": "x", "cypher": "x"}},
                                     {"global": {"report": {"trends": ["r1", "nope"]}}})
assert st["report"]["trends"] == ["r1", "nope"] and any("'nope' is not a rule" in w for w in warns)
assert resolve_config({}, {})[0]["report"]["trends"][0] == "exposure"
from eyehound_scanner.rules import check_rule
assert any("exposure needs items: edges" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "x", "exposure": True}, "f"))

# --- in the scanner: items get their figures and severity, the exposure is in run_metrics, the state and the report
# a group of APAC controls APAC's DA; only CORP users are in it (another forest's users): not 0 % of APAC but 2 / 10
node(A + "1300", "XG@APAC.LOCAL", "Group", domain="APAC.LOCAL", enabled=None)
edge(A + "1300", "GenericAll", A + "500")
edge(D + "1005", "MemberOf", A + "1300")
edge(D + "1006", "MemberOf", A + "1300")
base = tempfile.mkdtemp()
rules, conf, data = (os.path.join(base, d) for d in ("rules", "config", "data"))
for d in (rules, conf, data):
    os.makedirs(d)
with open(os.path.join(rules, "r-choke.yaml"), "w") as f:
    f.write("""id: r-choke
name: Choke points
kind: alert
severity: critical
items: edges
group: holder
exposure: true
cypher: |
  MATCH p=(s)-[r:{{traversable_edges}}]->(t:Tag_Tier_Zero) // expo
  RETURN p LIMIT {{max_items}}
""")
with open(os.path.join(conf, "eyehound.yaml"), "w") as f:
    f.write("outputs:\n  - type: file\n    path: events.ndjson\n"
            "exposure:\n  critical: 50\n  high: 5\n  moderate: 5\n  minimum: moderate\n")
state = State(os.path.join(data, "eyehound.db"))
scanner = Scanner(eh, Config(rules, conf, data), state, data)
run, summary, events, _ = scanner.run()
assert summary["r-choke"]["status"] == "baseline" and summary["r-choke"]["count"] == 6, summary
items = {v["item"]["source"]["name"]: v["item"] for v in state.items("r-choke").values()}
assert items["HELPDESK@CORP.LOCAL"]["severity"] == "high"
assert items["HELPDESK@CORP.LOCAL"]["exposure"] == {"principals": 4, "of": 10, "percent": 40.0, "all_domains": 4,
                                                    "direct_controllers": 3, "partial": False}
assert items["DOMAIN USERS@CORP.LOCAL"]["severity"] == "critical"
assert items["E1@EMEA.LOCAL"]["severity"] == "moderate"
assert "minimum for a path into Tier Zero" in items["E1@EMEA.LOCAL"]["severity_reason"]
assert items["A1@APAC.LOCAL"]["severity"] == "critical" and items["A1@APAC.LOCAL"]["exposure"]["principals"] == 4
xg = items["XG@APAC.LOCAL"]
assert xg["severity"] == "high" and xg["exposure"]["percent"] == 20.0 and xg["exposure"]["from"] == ["CORP.LOCAL"], xg
assert "2 / 10 enabled users and computers outside Tier Zero of CORP.LOCAL" in xg["severity_reason"]
assert "from" not in items["A1@APAC.LOCAL"]["exposure"]
from eyehound_scanner.outputs import item_fields          # events and /api/items: the figures only, the rest in the report
assert item_fields(xg)["exposure"] == {"percent": 20.0, "principals": 2, "of": 10, "partial": False}, item_fields(xg)
assert item_fields(xg)["severity"] == "high" and "severity_reason" not in item_fields(xg)
metrics = [e for e in events if e["event"] == "run_metrics"][0]
assert metrics["exposure"]["by_environment"]["EMEA.LOCAL"]["percent"] == 4.0
assert set(metrics["exposure"]) == {"by_environment", "partial"}       # the walk's internals stay in the logs
assert [c for _, c in state.history("(exposure)", environment="CORP.LOCAL")] == [10]
d = report.embedded(report.build(run, summary, scanner.config, state, scanner.changes, [], scanner.exposure,
                                 None, scanner.paths)["report.html"])
assert d["exposure"]["by_environment"]["EMEA.LOCAL"] == {"principals": 1, "of": 25, "percent": 4.0}
assert d["exposure"]["sessions_left_out"] == 1 and d["exposure"]["history"]["CORP.LOCAL"][-1][1] == 10
assert "HUB@APAC.LOCAL" in [o["name"] for o in d["exposure"]["top_fixes"]["objects"]]
found = {i["text"]: i for r in d["rules"] for i in r["items"]}
xg_item = [i for t, i in found.items() if t.startswith("XG@APAC.LOCAL")][0]
assert xg_item["exposure"]["from"] == ["CORP.LOCAL"] and xg_item["exposure"]["percent"] == 20.0
assert any("exposure 40.00 % (4 / 10 enabled users and computers outside Tier Zero of CORP.LOCAL)" in (i["why"] or "")
           for i in found.values())
# the graphs: what reaches each holder, two hops back, with names; not in run_metrics
assert "paths" not in metrics["exposure"] and d["paths"]["holders"]
# a domain whose newest object is 80 days old: a warning (logs, report, run_metrics), not an alert
assert list(metrics["stale_domains"]) == ["EMEA.LOCAL"] and metrics["stale_domains"]["EMEA.LOCAL"]["days"] in (79, 80)
d = report.embedded(report.build(run, summary, scanner.config, state, scanner.changes, [], scanner.exposure,
                                 scanner.stale)["report.html"])
assert any(b["title"] == "EMEA.LOCAL: no longer collected?" for b in d["banners"]) and d["stale"]["EMEA.LOCAL"] in (79, 80)
assert not [e for e in events if e["event"] not in ("run_metrics",)]
assert scanner.exposure["top_fixes"]["objects"][0]["name"] == "DOMAIN USERS@CORP.LOCAL"      # its whole domain (report)
# the page filters the top fixes per domain on their environment (report.js; the Chromium test draws it)
hub = [o for o in d["exposure"]["top_fixes"]["objects"] if o["name"] == "HUB@APAC.LOCAL"][0]
assert hub["environment"] == "APAC.LOCAL" and hub["principals"] >= 1

# --- run 2: E2 now controls E1, its exposure grows to 8 %: same item, higher severity, item_escalated
edge(E + "1002", "GenericWrite", E + "1001")
AS_OF[0] = "2026-12-02T08:00:00Z"
run, summary, events, _ = scanner.run()
assert summary["r-choke"]["status"] == "ok" and summary["r-choke"]["appeared"] == 0
up = [e for e in events if e["event"] == "item_escalated"]
assert len(up) == 1 and up[0]["previous_severity"] == "moderate" and up[0]["severity"] == "high", up
assert up[0]["exposure"]["principals"] == 2 and up[0]["principal"]["name"] == "E1@EMEA.LOCAL"
assert "severity" not in up[0]["rule"]                                  # one severity in events: the item's
with open(os.path.join(data, "events.ndjson")) as f:
    assert "item_escalated" in [json.loads(line)["event"] for line in f]
# run 3: nothing changes, nothing escalates (only up, once)
AS_OF[0] = "2026-12-03T08:00:00Z"
run, summary, events, _ = scanner.run()
assert not [e for e in events if e["event"] == "item_escalated"]

# a run that falls back on the rule's severity (critical here) then measures again: no escalation either way
import eyehound_scanner.exposure as exposure_module
real_measure = exposure_module.Exposure.measure
exposure_module.Exposure.measure = lambda self, holders: {"error": "boom"}
AS_OF[0] = "2026-12-03T09:00:00Z"
run, summary, events, _ = scanner.run()
exposure_module.Exposure.measure = real_measure
assert all(v["item"]["severity_reason"] == "rule severity (exposure failed)" for v in state.items("r-choke").values())
AS_OF[0] = "2026-12-03T10:00:00Z"
run, summary, events, _ = scanner.run()
assert not [e for e in events if e["event"] == "item_escalated"]
AS_OF[0] = "2026-12-03T11:00:00Z"
run, summary, events, _ = scanner.run()
assert not [e for e in events if e["event"] == "item_escalated"]

# --- freshness (fresh.py): what the last collections no longer see is gone from AD. U9 was deleted (seen 30 days
# ago) but holds GenericAll on DA; U1 left HD-GROUP (the edge not seen since); C1's local groups were last read 30
# days ago (C2's at the last collection), so U2's AdminTo on C1, dated by the analysis, is judged by that read
node(D + "1009", "U9@CORP.LOCAL", "User")
NODES[D + "1009"]["lastseen"] = OLD
edge(D + "1009", "GenericAll", D + "500")
EDGES[EDGES.index((D + "1001", "MemberOf", D + "1200", FRESH))] = (D + "1001", "MemberOf", D + "1200", OLD)
edge("LG-C1", "LocalToComputer", D + "2001", OLD)
edge("LG-C2", "LocalToComputer", D + "2002", FRESH)
AS_OF[0] = "2026-12-03T12:00:00Z"
run, summary, events, _ = scanner.run()
assert summary["r-choke"]["stale"] == 1 and summary["r-choke"]["count"] == 6, summary["r-choke"]
items = {v["item"]["source"]["name"]: v["item"] for v in state.items("r-choke").values()}
assert "U9@CORP.LOCAL" not in items and "E1@EMEA.LOCAL" in items            # EMEA judged by its own last collection
assert items["HELPDESK@CORP.LOCAL"]["exposure"]["principals"] == 2           # itself and C1 (its session)
assert scanner.exposure["by_environment"]["CORP.LOCAL"]["of"] == 10          # U9 not counted either
metrics = [e for e in events if e["event"] == "run_metrics"][0]
assert metrics["freshness"]["left_out"] == {"r-choke": 1} and metrics["freshness"]["walk_left_out"] == 2, metrics["freshness"]
# freshness_days: 0, every object and edge counts again
with open(os.path.join(conf, "eyehound.yaml"), "w") as f:
    f.write("outputs:\n  - type: file\n    path: events.ndjson\n"
            "freshness_days: 0\nexposure:\n  critical: 50\n  high: 5\n  moderate: 5\n  minimum: moderate\n")
AS_OF[0] = "2026-12-03T13:00:00Z"
run, summary, events, _ = scanner.run()
items = {v["item"]["source"]["name"]: v["item"] for v in state.items("r-choke").values()}
assert "U9@CORP.LOCAL" in items and items["HELPDESK@CORP.LOCAL"]["exposure"]["principals"] == 4
assert scanner.exposure["by_environment"]["CORP.LOCAL"]["of"] == 11

# --- exposure.scope: forest (the default) sums a forest's domains; APAC and CORP in one forest, EMEA alone
FORESTS.append(("APAC.LOCAL", "CORP.LOCAL"))
AS_OF[0] = "2026-12-03T14:00:00Z"
run, summary, events, _ = scanner.run()
items = {v["item"]["source"]["name"]: v["item"] for v in state.items("r-choke").values()}
by = scanner.exposure["by_environment"]
forest_of = by["APAC.LOCAL"]["of"] + by["CORP.LOCAL"]["of"]
assert scanner.exposure["forests"] == [["APAC.LOCAL", "CORP.LOCAL"]]
a1 = items["A1@APAC.LOCAL"]
assert a1["exposure"]["of"] == forest_of and a1["exposure"]["forest"] == ["APAC.LOCAL", "CORP.LOCAL"], a1["exposure"]
assert "of the forest of APAC.LOCAL" in a1["severity_reason"]
xg = items["XG@APAC.LOCAL"]["exposure"]                  # CORP's users are of its forest now: no "from"
assert "from" not in xg and xg["principals"] == 2 and xg["of"] == forest_of
e1 = items["E1@EMEA.LOCAL"]["exposure"]                  # alone in its forest: as per domain
assert "forest" not in e1 and e1["of"] == by["EMEA.LOCAL"]["of"]
# exposure.scope: domain, each domain alone again
with open(os.path.join(conf, "eyehound.yaml"), "w") as f:
    f.write("outputs:\n  - type: file\n    path: events.ndjson\n"
            "freshness_days: 0\nexposure:\n  critical: 50\n  high: 5\n  moderate: 5\n  minimum: moderate\n"
            "  scope: domain\n")
AS_OF[0] = "2026-12-03T15:00:00Z"
QUERIES.clear()
run, summary, events, _ = scanner.run()
xg = [v["item"] for v in state.items("r-choke").values() if v["item"]["source"]["name"] == "XG@APAC.LOCAL"][0]
assert xg["exposure"]["from"] == ["CORP.LOCAL"] and "forest" not in xg["exposure"] and "forests" not in scanner.exposure
assert not [q for q in QUERIES if "(a:Domain)-[:SameForestTrust]" in q]
assert any("scope must be one of" in p for p in check_global({"exposure": {"scope": "tenant"}}))
FORESTS.clear()

# --- exposure off: the rule's severity, no walk
with open(os.path.join(conf, "eyehound.yaml"), "w") as f:
    f.write("exposure: {enabled: false}\n")
QUERIES.clear()
AS_OF[0] = "2026-12-04T08:00:00Z"
run, summary, events, _ = scanner.run()
assert scanner.exposure is None and not any(q.startswith("MATCH (n)-[r:") for q in QUERIES)   # no walk
assert all("severity" not in v["item"] for v in state.items("r-choke").values())
print("exposure ok")
