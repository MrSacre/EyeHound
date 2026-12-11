import json, logging, os, re, shutil, sys, tempfile, textwrap, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "scanner")]
import signing
from eyehound import EyeHound
from eyehound_scanner.config import Config
from eyehound_scanner.state import State
from eyehound_scanner.scan import Scanner
from eyehound_scanner import report
from eyehound_scanner.rules import check_rule, render, version_ok, strip_cypher, counts, edge_builtins

D = "S-1-5-21-1-"


def user(rid, name, t0=False, domain="CORP.LOCAL"):
    return {"label": f"{name}@{domain}", "kind": "User", "objectId": D + str(rid), "isTierZero": t0,
            "properties": {"name": f"{name}@{domain}", "objectid": D + str(rid), "domain": domain}}


# what the fake BloodHound answers, changed by the test between runs
WORLD = {"as_of": "2026-11-30T08:00:00.123456Z", "kinds": {"User", "Tag_Tier_Zero"}, "edges": {"GenericAll"},
         "alert": [user(1, "ALICE"), user(2, "BOB")], "posture": [user(3, "OLD1"), user(4, "OLD2")],
         "edges_graph": None, "fail": set(),
         "domains": [("CORP.LOCAL", True), ("EMEA.LOCAL", True), ("OLD.LOCAL", False)], "tenants": [],
         "group_graph": None, "tenant_of": {}, "counts": [], "aliases": [],
         # BloodHound's data quality stats per domain id (the fake's domain ids are their names)
         "quality": {"CORP.LOCAL": {"local_group_completeness": 0.0656, "session_completeness": 0.198,
                                    "computers": 100, "created_at": "2026-11-30T08:00:00.5Z"}}}
QUERIES, POSTS = [], []


class BH(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v2/datapipe/status":
            return self.send(200, {"data": {"last_complete_analysis_at": WORLD["as_of"]}})
        if self.path == "/api/v2/available-domains":
            return self.send(200, {"data": [{"type": "active-directory", "name": n, "id": n, "collected": c}
                                            for n, c in WORLD["domains"]]
                                   + [{"type": "azure", "name": n, "id": i, "collected": c} for i, n, c in WORLD["tenants"]]})
        m = re.match(r"/api/v2/ad-domains/([^/]+)/data-quality-stats\?(.*)$", self.path)
        if m:
            assert "limit=1" in m.group(2) and "sort_by=-created_at" in m.group(2)
            row = WORLD["quality"].get(m.group(1))
            return self.send(200, {"data": [row] if row else [], "count": 1 if row else 0})
        if self.path == "/api/version":
            return self.send(200, {"data": {"server_version": "v9.3.0"}})
        self.send(404)                                   # extensions-edges: built-in edge list

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert self.headers["Signature"] == signing.expected_signature("POST", self.path, self.headers["RequestDate"], body)
        q = json.loads(body)["query"]; QUERIES.append(q)
        m = re.match(r"MATCH \(n:(\w+)\) RETURN n LIMIT 1$", q)
        if m:
            return self.send(200, {"data": {"nodes": {"1": user(9, "X")}, "edges": []}}) if m.group(1) in WORLD["kinds"] \
                else self.send(404)
        m = re.match(r"MATCH p=\(\)-\[:(\w+)\]->\(\) RETURN p LIMIT 1$", q)
        if m:
            return self.send(200, {"data": {"nodes": {"1": user(9, "X"), "2": user(8, "Y")},
                                            "edges": [{"source": "1", "target": "2", "kind": m.group(1)}]}}) \
                if m.group(1) in WORLD["edges"] else self.send(404)
        m = re.match(r"MATCH \(n:AZBase\) WHERE n.objectid IN \[(.*)\] RETURN n$", q)
        if m:                                            # the tenant ids of Entra objects, with properties
            ids = json.loads("[" + m.group(1) + "]")
            nodes = {str(i): {"label": x, "kind": "AZBase", "objectId": x, "properties": {"objectid": x, "tenantid": WORLD["tenant_of"][x]}}
                     for i, x in enumerate(ids) if x in WORLD["tenant_of"]}
            return self.send(200, {"data": {"nodes": nodes, "edges": []}}) if nodes else self.send(404)
        if "MATCH (d:Domain)-[:Contains]->(n)" in q:   # the objects' domain name when not the Domain node's
            cells = [c for d, a in WORLD["aliases"] for c in ({"key": "domain", "value": d}, {"key": "alias", "value": a})]
            return self.send(200, {"data": {"nodes": {}, "edges": [], "literals": cells}}) if cells else self.send(404)
        if "// counts" in q:                             # a counts rule: rows as key / value pairs
            cells = [c for env, n in WORLD["counts"] for c in ({"key": "environment", "value": env},
                                                                {"key": "count", "value": n})]
            return self.send(200, {"data": {"nodes": {}, "edges": [], "literals": cells}}) if cells else self.send(404)
        if "// group" in q:
            return self.send(200, {"data": WORLD["group_graph"]})
        for name in ("alert", "posture", "edges"):
            if f"// {name}" in q:
                if name in WORLD["fail"]:
                    return self.send(500, {"errors": [{"message": "boom"}]})
                if name == "edges":
                    return self.send(200, {"data": WORLD["edges_graph"]})
                found = WORLD[name]
                limit = int(re.search(r"LIMIT (\d+)", q).group(1))
                return self.send(200, {"data": {"nodes": {str(i): n for i, n in enumerate(found[:limit])}, "edges": []}}) \
                    if found else self.send(404)
        self.send(400, {"errors": [{"message": "unexpected query " + q}]})


class Sink(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        POSTS.append((self.path, self.headers.get("Authorization"),
                      self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()


def start(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}"


BH_URL, SINK = start(BH), start(Sink)
os.environ["SINK_TOKEN"] = "secret-token"
base = tempfile.mkdtemp()
RULES, CONF, DATA = (os.path.join(base, d) for d in ("rules", "config", "data"))
for d in (RULES, os.path.join(CONF, "rules"), DATA):
    os.makedirs(d)


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def rule(rid, kind, marker, extra="", cypher=None):
    write(os.path.join(RULES, rid + ".yaml"), f"""id: {rid}
name: Rule {rid} <b>
kind: {kind}
severity: high
category: Test
description: test rule
{extra}
cypher: |
  {cypher or f"MATCH (n:User) // {marker}"}
  RETURN n LIMIT {{{{max_items}}}}
""")


rule("r-alert", "alert", "alert", "requires: {kinds: [User]}")
rule("r-posture", "posture", "posture", "params: {days: 180}",
     "MATCH (n:User) WHERE n.x < {{days}} // posture")
rule("r-okta", "alert", "alert", "requires: {kinds: [OktaUser]}")
rule("r-version", "alert", "alert", "requires: {bloodhound: '>=10.0'}")
write(os.path.join(RULES, "r-edges.yaml"), """id: r-edges
name: Edges
kind: alert
items: edges
requires: {edges: [GenericAll]}
cypher: |
  MATCH p=(s)-[r:{{traversable_edges}}]->(t) // edges
  RETURN p LIMIT {{max_items}}
""")
WORLD["edges_graph"] = {"nodes": {"1": user(5, "HELPDESK"), "2": user(6, "ADM", t0=True), "3": user(7, "GRP")},
                        "edges": [{"source": "3", "target": "2", "kind": "GenericAll"},
                                  {"source": "1", "target": "3", "kind": "MemberOf"}]}
write(os.path.join(CONF, "eyehound.yaml"), f"""
max_items: 50
outputs:
  - type: file
    path: events.ndjson
  - type: webhook
    url: {SINK}/hook
  - type: http
    url: {SINK}/collector
    token_env: SINK_TOKEN
    gone: true
  - type: http
    url: http://127.0.0.1:1/nowhere
""")

eh = EyeHound(BH_URL, signing.TOKEN_ID, signing.TOKEN_KEY, retries=0)
config = Config(RULES, CONF, DATA)
state = State(os.path.join(DATA, "eyehound.db"))
scanner = Scanner(eh, config, state, DATA)


def scan():
    POSTS.clear()
    run, summary, events, failures = scanner.run()
    report.write_all(DATA, report.build(run, summary, config, state, scanner.changes, failures, scanner.exposure,
                                        scanner.stale, scanner.paths, scanner.quality))
    return summary, events, failures


def kinds(events):
    return sorted(e["event"] for e in events)


# --- units: rule checks, rendering, versions
assert any("writes to the graph" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "MATCH (n) SET n.a = 1"}, "f"))
assert not check_rule({"id": "x-1", "name": "x", "cypher": "MATCH (n) WHERE n.description = 'SET me' RETURN n"}, "f")
assert "DELETE" not in strip_cypher("MATCH (n) // DELETE later\nRETURN n")
assert any("did you mean 'severity'" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "x", "severty": "low"}, "f"))
assert any("params has no" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "{{nope}}"}, "f"))
assert render({"cypher": "{{a}} {{b}} {{traversable_edges}} {{max_items}}", "params": {"a": 'x"y', "b": ["-513"]}},
              {"traversable_edges": ["A", "B"], "max_items": 7}) == '"x\\"y" ["-513"] A|B 7'
assert version_ok(">=9.3", "v9.3.0") and not version_ok(">=9.10", "v9.3.0") and version_ok("<10", "v9.10.1")
assert not version_ok(">=8.9", None)

# --- run 1, first install: every rule that runs is a baseline, nothing is sent but the run metrics
summary, events, failures = scan()
assert {r: s["status"] for r, s in summary.items()} == {"r-alert": "baseline", "r-posture": "baseline",
                                                         "r-edges": "baseline", "r-okta": "skipped",
                                                         "r-version": "skipped"}, summary
assert summary["r-okta"]["reason"] == "no OktaUser in the graph"
assert "this one is v9.3.0" in summary["r-version"]["reason"]
assert kinds(events) == ["run_metrics"]
assert len(failures) == 1 and "http output" in failures[0]          # the unreachable collector, the rest still went
assert "1 events kept, sent again at the next check" in failures[0]   # its run_metrics wait in the outbox
assert [f for f in os.listdir(os.path.join(DATA, "outbox")) if f.startswith("http-")]
assert summary["r-edges"]["count"] == 1                             # MemberOf left out
assert state.items("r-edges")[f"{D}7|GenericAll|{D}6"]["item"]["text"] == "GRP@CORP.LOCAL -[GenericAll]-> ADM@CORP.LOCAL"
assert any("|GenericAll|" in q for q in QUERIES)            # the built-in edge list, extensions-edges is 404

# --- run 2: CAROL appears, ALICE is gone; posture changes send nothing
WORLD["as_of"] = "2026-12-07T08:00:00Z"
WORLD["alert"] = [user(2, "BOB"), user(10, "CAROL", domain="EMEA.LOCAL")]
WORLD["posture"] = [user(3, "OLD1")]
assert scanner.due() == (True, "2026-12-07T08:00:00Z")
summary, events, failures = scan()
assert {k: v for k, v in summary["r-alert"].items() if k not in ("seconds", "by_environment")} == {
    "status": "ok", "reason": None, "count": 2, "appeared": 1, "gone": 1, "excluded": 0, "truncated": False}
assert summary["r-alert"]["by_environment"] == {"CORP.LOCAL": 1, "EMEA.LOCAL": 1}
assert summary["r-alert"]["seconds"] >= 0
assert summary["r-posture"]["gone"] == 1 and summary["r-posture"]["appeared"] == 0
appeared = [e for e in events if e["event"] == "item_appeared"]
assert len(appeared) == 1 and appeared[0]["principal"]["name"] == "CAROL@EMEA.LOCAL" and appeared[0]["key"] == D + "10"
assert appeared[0]["principal"]["kind"] == "user" and "object" not in appeared[0]       # the library's shape
assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", appeared[0]["time"]) and set(appeared[0]["rule"]) == {"id", "name", "category"}
assert "run_id" not in appeared[0] and "severity_reason" not in appeared[0]
assert appeared[0]["rule"]["id"] == "r-alert" and appeared[0]["data_as_of"] == "2026-12-07T08:00:00Z"
hooks = [p for p in POSTS if p[0] == "/hook"]
assert len(hooks) == 1 and "CAROL@EMEA.LOCAL" in json.loads(hooks[0][2])["text"]          # metrics not sent to chat
collector = [p for p in POSTS if p[0] == "/collector"][0]
assert collector[1] == "secret-token"
lines = [json.loads(l) for l in collector[2].splitlines()]
assert sorted(l["event"] for l in lines) == ["item_appeared", "item_gone", "run_metrics"]    # gone: true there only
with open(os.path.join(DATA, "events.ndjson")) as f:
    in_file = [json.loads(l)["event"] for l in f]
assert "item_gone" not in in_file and "item_present" not in in_file and in_file.count("item_appeared") == 1
assert scanner.due()[0] is False                                    # same analysis: no new run due
page = open(os.path.join(DATA, "report.html")).read()
# one page, its data as JSON (no "<" can close the block early), drawn by its own script, allowed by hash only
d = report.embedded(page)
by_id = {r["id"]: r for r in d["rules"]}
assert "Rule r-alert \\u003cb\\u003e" in page and "Rule r-alert <b" not in page and by_id["r-alert"]["name"].startswith("Rule r-alert <b>")
assert by_id["r-okta"]["reason"] == "no OktaUser in the graph" and by_id["r-okta"]["status"] == "skipped"
assert "script-src 'sha256-" in page and "unsafe-eval" not in page and page.count("<script") == 2
carol = [i for i in by_id["r-alert"]["items"] if "CAROL" in i["text"]][0]
assert carol["env"] == "EMEA.LOCAL" and carol["new"] and by_id["r-alert"]["appeared"] == 1
assert "EMEA.LOCAL" in d["envs"] and "CORP.LOCAL" in d["envs"]
assert [c for _, c in state.history("r-alert", environment="EMEA.LOCAL")] == [0, 1]   # absent at run 1, 1 now
run_metrics = [e for e in events if e["event"] == "run_metrics"][0]
assert run_metrics["rules"]["r-alert"]["by_environment"] == {"CORP.LOCAL": 1, "EMEA.LOCAL": 1}
# how much BloodHound read on the computers of each collected domain: run_metrics, the report's domains and a banner
assert run_metrics["collection"] == {"CORP.LOCAL": {"local_groups": 0.0656, "sessions": 0.198, "computers": 100,
                                                    "as_of": "2026-11-30T08:00:00Z"}}, run_metrics["collection"]
assert d["quality"]["CORP.LOCAL"]["local_groups"] == 0.0656
assert [b["title"] for b in d["banners"] if b.get("env") == "CORP.LOCAL"] == ["CORP.LOCAL: local groups read on 7 % of its computers"]
# every finding as CSV (Excel: BOM, CRLF), a name that a spreadsheet would run starts with a quote
import csv as csv_module
with open(os.path.join(DATA, "findings.csv"), encoding="utf-8-sig", newline="") as f:
    table = list(csv_module.DictReader(f))
assert {r["rule_id"] for r in table} >= {"r-alert", "r-edges"} and all(r["rule_id"] != "r-count" for r in table)
edge_row = [r for r in table if r["rule_id"] == "r-edges"][0]
from eyehound_scanner.remedies import EDGE_REMEDIATION
assert edge_row["edge"] == "GenericAll" and edge_row["remediation"] == EDGE_REMEDIATION["GenericAll"]
assert edge_row["target_count"] == "1" and edge_row["environment"] == "CORP.LOCAL"
assert report.cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and report.cell("-1+2") == "'-1+2" and report.cell(4.5) == 4.5
assert open(os.path.join(DATA, "findings.csv"), "rb").read().startswith(b"\xef\xbb\xbfrule_id,")
from eyehound_scanner.rules import environment
assert environment({"label": "BOB@EMEA.CORP", "kind": "User"}) == "EMEA.CORP"
assert environment({"label": "SRV01.EMEA.CORP", "kind": "Computer"}) == "EMEA.CORP"
assert any("max_items" not in q and "LIMIT 50" in q for q in QUERIES)

# --- objects of a domain BloodHound did not collect go under "(not collected)"; an edge goes to its target's domain
WORLD["as_of"] = "2026-12-08T08:00:00Z"
WORLD["alert"] = [user(2, "BOB"), user(10, "CAROL", domain="EMEA.LOCAL"), user(11, "GHOST", domain="OLD.LOCAL")]
WORLD["edges_graph"]["nodes"]["3"] = user(7, "GRP", domain="OLD.LOCAL")
summary, events, failures = scan()
assert summary["r-alert"]["by_environment"] == {"CORP.LOCAL": 1, "EMEA.LOCAL": 1, "(not collected)": 1}
ghost = [e for e in events if e["event"] == "item_appeared"][0]
assert ghost["environment"] == "(not collected)" and ghost["key"] == D + "11"
assert summary["r-edges"]["by_environment"] == {"CORP.LOCAL": 1}          # OLD.LOCAL holder, CORP.LOCAL target
envs = report.embedded(open(os.path.join(DATA, "report.html")).read())["envs"]
assert "(not collected)" in envs and "OLD.LOCAL" not in envs
WORLD["alert"] = [user(2, "BOB"), user(10, "CAROL", domain="EMEA.LOCAL")]
WORLD["edges_graph"]["nodes"]["3"] = user(7, "GRP")

# --- run 3: nothing changes, emit: all sends every alert item; a failed rule keeps its state frozen
with open(os.path.join(CONF, "eyehound.yaml")) as f:
    conf = f.read()
cur = conf.replace("path: events.ndjson", "path: events.ndjson\n    emit: all")
write(os.path.join(CONF, "eyehound.yaml"), cur)
WORLD["fail"] = {"posture"}
summary, events, failures = scan()
assert summary["r-alert"]["appeared"] == 0 and kinds(events).count("item_present") == 3   # 2 users + 1 edge
assert summary["r-posture"]["status"] == "failed" and "boom" in summary["r-posture"]["reason"]
assert len(state.items("r-posture")) == 1                           # frozen, nothing reported gone
WORLD["fail"] = set()

# --- exclusions and realert from the rules: key of eyehound.yaml
write(os.path.join(CONF, "eyehound.yaml"), cur + "rules:\n" + textwrap.indent(f"""
r-alert:
  realert_after: 1h
  exclude:
    - {{objectid: "{D}10", reason: test account, until: 2999-01-01}}
    - {{objectid: "{D}2", reason: expired, until: 2000-01-01}}
nope-rule: {{enabled: false}}
""", "  "))
state.db.execute("UPDATE items SET last_sent = '2000-01-01T00:00:00Z' WHERE rule_id = 'r-alert'")
state.db.commit()
summary, events, failures = scan()
assert summary["r-alert"]["count"] == 1 and summary["r-alert"]["excluded"] == 1 and summary["r-alert"]["gone"] == 1
assert [e["key"] for e in events if e["event"] == "item_realert"] == [D + "2"]       # BOB, sent long ago
assert any("'nope-rule' is not a rule" in w for w in config.warnings)
assert config.rules["r-alert"]["origin"] == "overridden"

# --- a broken eyehound.yaml: the last good config is kept, the error is reported
OVR = os.path.join(CONF, "eyehound.yaml")
kept = open(OVR).read()
write(OVR, "r-alert: [\n")
summary, events, failures = scan()
assert config.error and any("eyehound.yaml:" in p and "not valid YAML" in p for p in config.error)
assert summary["r-alert"]["excluded"] == 1                                            # previous config still applies
assert [e for e in events if e["event"] == "config_error"]
assert "Config refused" in open(os.path.join(DATA, "report.html")).read()
write(OVR, kept)
# --- a broken rule file never refuses the config: that rule is skipped, the rest runs, a warning says why
write(os.path.join(CONF, "rules", "bad.yaml"), "id: custom-bad\nname: bad\ncypher: MATCH (n) DETACH DELETE n\n")
write(os.path.join(CONF, "rules", "broken.yaml"), "id: x\n  bad: [\n")
summary, events, failures = scan()
assert not config.error and "custom-bad" not in summary and summary["r-alert"]["excluded"] == 1
assert any("bad.yaml" in w and "writes to the graph" in w and "skipped until the file is fixed" in w for w in config.warnings)
assert any("broken.yaml:" in w and "not valid YAML" in w for w in config.warnings), config.warnings
assert not [e for e in events if e["event"] == "config_error"]
assert "skipped until the file is fixed" in open(os.path.join(DATA, "report.html")).read()
os.remove(os.path.join(CONF, "rules", "bad.yaml")); os.remove(os.path.join(CONF, "rules", "broken.yaml"))
# rules in subfolders (rules/okta/), .yml too; hidden folders (.git) left out
os.makedirs(os.path.join(CONF, "rules", "okta"), exist_ok=True)
os.makedirs(os.path.join(CONF, "rules", ".git"), exist_ok=True)
OKTA = os.path.join(CONF, "rules", "okta", "okta-admins.yml")
write(OKTA, "id: custom-okta-admins\nname: Okta admins\nkind: posture\nseverity: low\ncypher: |\n  MATCH (n:OktaUser) RETURN n LIMIT {{max_items}}\n")
write(os.path.join(CONF, "rules", ".git", "junk.yaml"), "not: [a rule\n")
config.load()
assert not config.error and not [w for w in config.warnings if "rules/" in w], (config.error, config.warnings)
assert config.rules["custom-okta-admins"]["name"] == "Okta admins"
# a rule that ran and is now broken: its last valid version keeps running
write(OKTA, "id: custom-okta-admins\nname: Okta admins v2\ncypher: MATCH (n) SET n.x = 1 RETURN n\n")
config.load()
assert not config.error and config.rules["custom-okta-admins"]["name"] == "Okta admins", config.rules.get("custom-okta-admins")
assert any("okta-admins.yml" in w and "last valid version" in w for w in config.warnings), config.warnings
# a new file taking an id already in use is the one skipped (sorted first or not)
write(os.path.join(CONF, "rules", "okta", "again.yaml"), "id: custom-okta-admins\nname: again\ncypher: MATCH (n) RETURN n LIMIT 1\n")
config.load()
assert config.rules["custom-okta-admins"]["name"] == "Okta admins"
assert any("again.yaml" in w and "already used by rules/okta/okta-admins.yml" in w for w in config.warnings), config.warnings
shutil.rmtree(os.path.join(CONF, "rules", "okta")); shutil.rmtree(os.path.join(CONF, "rules", ".git"))
config.load()
assert not config.error and "custom-okta-admins" not in config.rules
# a broken rule in the image does not stop the scanner either: skipped with a warning
write(os.path.join(RULES, "zz-broken.yml"), "id: zz-broken\nname: broken\ncypher: MATCH (n) DELETE n\n")
other = Config(RULES, CONF, tempfile.mkdtemp())
other.load()
assert "zz-broken" not in other.rules and any("zz-broken.yml" in w and "skipped" in w for w in other.warnings)
os.remove(os.path.join(RULES, "zz-broken.yml"))

# --- a user rule replacing a default one with another cypher: new baseline, nothing sent
write(os.path.join(CONF, "rules", "mine.yaml"), """id: r-alert
name: Mine
cypher: |
  MATCH (n:User) WHERE n.enabled // alert
  RETURN n LIMIT {{max_items}}
""")
summary, events, failures = scan()
assert summary["r-alert"]["status"] == "baseline" and summary["r-alert"]["reason"] == "cypher changed"
assert not [e for e in events if e["event"].startswith("item_appeared")]
assert any("replaces the default rule 'r-alert'" in w for w in config.warnings)
os.remove(os.path.join(CONF, "rules", "mine.yaml"))

# --- a rule new in an update, with new_rules: disabled; truncated results
small = conf.replace("max_items: 50", "max_items: 2\nnew_rules: disabled")
write(os.path.join(CONF, "eyehound.yaml"), small)
rule("r-new", "alert", "alert")
scanner.config = config = Config(RULES, CONF, DATA)
WORLD["alert"] = [user(i, f"U{i}") for i in range(20, 25)]
summary, events, failures = scan()
assert summary["r-new"] == {"status": "disabled", "reason": "new rule, new_rules: disabled"}
assert summary["r-okta"]["status"] == "skipped"          # skipped before, so not a new rule
assert summary["r-alert"]["truncated"] is True
WORLD["alert"] = WORLD["alert"][2:] + WORLD["alert"][:2]     # BloodHound answers in another order, still cut at 2
summary, events, failures = scan()
assert summary["r-alert"]["status"] == "ok" and summary["r-alert"]["truncated"] is True
assert not [e for e in events if e["event"] == "item_gone" and e["rule"]["id"] == "r-alert"]   # past the cut: kept
assert len(state.items("r-alert")) == 4                    # the 2 of the first answer and the 2 of this one
write(os.path.join(CONF, "eyehound.yaml"), small + "rules:\n  r-alert: {max_items: 10}\n")
summary, events, failures = scan()
assert summary["r-alert"]["truncated"] is False and summary["r-alert"]["count"] == 5
assert any("LIMIT 10" in q and "// alert" in q for q in QUERIES)

# --- the default rules shipped in the repo load and render
shipped = Config(os.path.join(ROOT, "scanner", "rules"), os.path.join(ROOT, "scanner", "examples", "config"), DATA)
assert shipped.load() and len(shipped.defaults) >= 10
for r in shipped.rules.values():
    render(r, {"traversable_edges": ["GenericAll", "MemberOf"], "control_edges": ["GenericAll"], "max_items": 1,
               "fresh_session": "true", "fresh_node": "true"})
# a rule's texts show its params' values, the user's override included; no {{...}} left in any shipped text
for r in shipped.rules.values():
    for key in ("name", "description", "remediation"):
        assert "{{" not in str(r.get(key) or ""), (r["id"], key)
assert "no logon for 180 days" in shipped.rules["users-inactive"]["description"]
assert "{{days}}" in shipped.defaults["users-inactive"]["description"]               # the template is kept
from eyehound_scanner.config import resolve
_, over, _, _ = resolve(shipped.defaults, {"global": {"rules": {"users-inactive": {"params": {"days": 90}}}}})
assert "no logon for 90 days" in over["users-inactive"]["description"]
assert "shorter than 15 characters" in shipped.rules["domains-short-min-password"]["description"]
from eyehound_scanner.rules import fill
assert fill("{{a}} and {{b}} and {{c}}", {"a": 1, "b": ["X", "Y"]}) == "1 and X, Y and {{c}}"
assert any("description uses {{nope}}" in p for p in check_rule(
    {"id": "custom-x", "name": "x", "description": "for {{nope}} days", "cypher": "MATCH (n) RETURN n LIMIT {{max_items}}"}, "x"))
# {{fresh_node}}: counting rules count only the nodes seen within freshness_days of their domain's last collection
from eyehound_scanner.fresh import Freshness
assert Freshness(None, 0, {"CORP.LOCAL": "2026-12-01T00:00:00Z"}).node_condition() == "true"
cond = Freshness(None, 7, {"CORP.LOCAL": "2026-12-08T10:00:00.5Z", "TEN1": "2026-12-02T00:00:00Z"}).node_condition()
assert cond == ('(n.lastseen IS NULL OR NOT toUpper(coalesce(n.domain, n.tenantid, "")) IN ["CORP.LOCAL", "TEN1"] OR '
                '(toUpper(coalesce(n.domain, n.tenantid, "")) = "CORP.LOCAL" AND toString(n.lastseen) >= "2026-12-01T10:00:00") OR '
                '(toUpper(coalesce(n.domain, n.tenantid, "")) = "TEN1" AND toString(n.lastseen) >= "2026-11-25T00:00:00"))'), cond
assert '"TEN1"' not in Freshness(None, 7, {"CORP.LOCAL": "2026-12-08T10:00:00Z", "TEN1": "2026-12-02T00:00:00Z"}) \
    .node_condition({"CORP.LOCAL"}) and Freshness(None, 7, {"X": "2026-12-08T10:00:00Z"}).node_condition(set()) == "true"
assert all(r.get("source", {}).get("license") == "MIT" for r in shipped.defaults.values() if r.get("source"))

# --- the read-only HTTP pages need the token
from eyehound_scanner.server import serve
srv = serve(0, "tok", DATA, state, config)
url = f"http://127.0.0.1:{srv.server_address[1]}"
try:
    urllib.request.urlopen(url + "/report")
    raise AssertionError("no token, still served")
except urllib.error.HTTPError as e:
    assert e.code == 401
import http.cookiejar
jar = http.cookiejar.CookieJar()
resp = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)).open(url + "/report?token=tok")
assert b"<title>EyeHound" in resp.read() and resp.url == url + "/report"     # the token left the address
assert [c.value for c in jar if c.name == "eyehound_token"] == ["tok"]
req = urllib.request.Request(url + "/report", headers={"Cookie": "eyehound_token=tok"})
assert b"eyehound-data" in urllib.request.urlopen(req).read()
try:
    urllib.request.urlopen(urllib.request.Request(url + "/../eyehound.db", headers={"Cookie": "eyehound_token=tok"}))
    raise AssertionError("served a file outside the pages")
except urllib.error.HTTPError as e:
    assert e.code == 404
try:
    urllib.request.urlopen(url + "/findings.csv")
    raise AssertionError("findings.csv without the token")
except urllib.error.HTTPError as e:
    assert e.code == 401
resp = urllib.request.urlopen(urllib.request.Request(url + "/findings.csv", headers={"Cookie": "eyehound_token=tok"}))
assert resp.headers["Content-Type"].startswith("text/csv") and b"rule_id" in resp.read()
req = urllib.request.Request(url + "/api/items/r-edges", headers={"Authorization": "Bearer tok"})
got = json.loads(urllib.request.urlopen(req).read())["items"][0]
assert got["edge"] == "GenericAll" and got["principal"]["kind"] == "user" and "source" not in got     # as in events
# a rule's count over the runs, of all domains and of one
want = [{"data_as_of": w, "count": n} for w, n in state.history("r-alert")]
req = urllib.request.Request(url + "/api/history/r-alert", headers={"Authorization": "Bearer tok"})
got = json.loads(urllib.request.urlopen(req).read())
assert got["points"] == want and len(want) >= 2 and got["environment"] is None
req = urllib.request.Request(url + "/api/history/r-alert?environment=CORP.LOCAL&limit=1", headers={"Authorization": "Bearer tok"})
got = json.loads(urllib.request.urlopen(req).read())
assert got["points"] == [{"data_as_of": w, "count": n} for w, n in state.history("r-alert", 1, "CORP.LOCAL")]
try:
    urllib.request.urlopen(urllib.request.Request(url + "/api/history/r-alert?limit=x", headers={"Authorization": "Bearer tok"}))
    raise AssertionError("bad limit accepted")
except urllib.error.HTTPError as e:
    assert e.code == 400
srv.shutdown()

# --- group: holder: one item per holder, edge kind and environment; Entra objects go to their tenant
assert any("group needs items: edges" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "x", "group": "holder"}, "f"))
assert any("group must be one of" in p for p in check_rule({"id": "x-1", "name": "x", "cypher": "x", "items": "edges", "group": "x"}, "f"))
write(os.path.join(CONF, "eyehound.yaml"), conf)
write(os.path.join(RULES, "r-group.yaml"), f"""id: r-group
name: Grouped
kind: alert
items: edges
group: holder
exclude:
- {{objectid: "{D}62", reason: edge target excluded}}
- {{key: "{D}5|WriteDacl|CORP.LOCAL", reason: group excluded}}
cypher: |
  MATCH p=(s)-[r:{{{{traversable_edges}}}}]->(t) // group
  RETURN p LIMIT {{{{max_items}}}}
""")


def az(oid, name, kind):
    return {"label": name, "kind": kind, "objectId": oid, "isTierZero": kind != "AZServicePrincipal"}


WORLD["tenants"] = [("TEN1", "TENANT ONE", True), ("TEN2", "TENANT TWO", True)]
WORLD["tenant_of"] = {"SP1": "TEN1", "APP1": "TEN1", "APP2": "TEN2"}
WORLD["group_graph"] = {
    "nodes": {"1": user(5, "HELPDESK"), "2": user(61, "ADM1", t0=True), "3": user(62, "ADM2", t0=True),
              "4": az("SP1", "SP@PHANTOMCORP", "AZServicePrincipal"), "5": az("APP1", "APP1@PHANTOMCORP", "AZApp"),
              "6": az("APP2", "APP2@OTHER", "AZApp"), "7": az("R1@TEN1", "GLOBAL ADMINISTRATOR@PHANTOM CORP", "AZRole"),
              "8": user(63, "ADM3", t0=True)},
    "edges": [{"source": "1", "target": "2", "kind": "GenericAll"}, {"source": "1", "target": "8", "kind": "GenericAll"},
              {"source": "1", "target": "3", "kind": "GenericAll"}, {"source": "1", "target": "2", "kind": "WriteDacl"},
              {"source": "4", "target": "5", "kind": "AZAddSecret"}, {"source": "4", "target": "6", "kind": "AZAddSecret"},
              {"source": "4", "target": "7", "kind": "AZMGGrantRole"}]}
scanner.config = config = Config(RULES, CONF, DATA)
QUERIES.clear()
summary, events, failures = scan()
assert summary["r-group"]["status"] == "baseline" and summary["r-group"]["count"] == 4, summary["r-group"]
assert summary["r-group"]["excluded"] == 2                      # the ADM2 edge, then the WriteDacl group
assert summary["r-group"]["by_environment"] == {"CORP.LOCAL": 1, "TENANT ONE": 2, "TENANT TWO": 1}
got = state.items("r-group")
ga = got[f"{D}5|GenericAll|CORP.LOCAL"]["item"]
assert ga["target_count"] == 2 and [t["name"] for t in ga["targets"]] == ["ADM1@CORP.LOCAL", "ADM3@CORP.LOCAL"]
assert ga["text"] == "HELPDESK@CORP.LOCAL -[GenericAll]-> 2 objects: ADM1@CORP.LOCAL, ADM3@CORP.LOCAL"
assert got["SP1|AZAddSecret|TENANT TWO"]["item"]["named_domain"] == "OTHER"
assert "SP1|AZMGGrantRole|TENANT ONE" in got                    # the role's tenant from its objectid
lookups = [q for q in QUERIES if "n:AZBase" in q]
assert len(lookups) == 1 and '"R1@TEN1"' not in lookups[0] and '"SP1"' in lookups[0]
grouped = [i for r in report.embedded(open(os.path.join(DATA, "report.html")).read())["rules"] if r["id"] == "r-group"
           for i in r["items"] if i["key"] == f"{D}5|GenericAll|CORP.LOCAL"][0]
assert grouped["target_count"] == 2 and [t["name"] for t in grouped["targets"]] == ["ADM1@CORP.LOCAL", "ADM3@CORP.LOCAL"]
# a new target of a known group sends nothing, a new holder does (with its targets)
WORLD["as_of"] = "2026-12-09T08:00:00Z"
g = WORLD["group_graph"]
g["nodes"]["9"] = user(64, "ADM4", t0=True)
g["nodes"]["10"] = user(70, "SVC")
g["edges"] += [{"source": "1", "target": "9", "kind": "GenericAll"}, {"source": "10", "target": "9", "kind": "AdminTo"}]
summary, events, failures = scan()
new = [e for e in events if e["event"] == "item_appeared" and e["rule"]["id"] == "r-group"]
assert [e["key"] for e in new] == [f"{D}70|AdminTo|CORP.LOCAL"] and new[0]["target_count"] == 1
assert new[0]["targets"][0]["name"] == "ADM4@CORP.LOCAL" and new[0]["principal"]["name"] == "SVC@CORP.LOCAL"
assert "source" not in new[0] and new[0]["edge"] == "AdminTo"
from eyehound_scanner.remedies import EDGE_REMEDIATION
assert new[0]["remediation"] == EDGE_REMEDIATION["AdminTo"] and "remediation" not in new[0]["rule"]
assert grouped is not None and [r for r in report.embedded(open(os.path.join(DATA, "report.html")).read())["rules"]
                                if r["id"] == "r-group"][0]["edge_fix"]["GenericAll"] == EDGE_REMEDIATION["GenericAll"]
# an edge rule without group: one target, still a list; the HEC envelope carries the event's time
from eyehound_scanner.outputs import event as make_event, Outputs
import eyehound_scanner.outputs as outputs_module
one = make_event("item_appeared", {"id": 1, "data_as_of": None}, {"id": "r"},
                 {"key": "k", "source": {"name": "A", "objectid": "1", "kind": "Base"}, "edge": "GenericAll",
                  "target": {"name": "B", "objectid": "2", "kind": "Domain", "tier_zero": True}})
assert one["principal"]["kind"] == "base" and one["targets"] == [{"name": "B", "objectid": "2", "kind": "domain",
                                                                  "tier_zero": True}] and one["target_count"] == 1
sent = []
real_post, outputs_module.post = outputs_module.post, lambda url, body, headers, insecure=False: sent.append(body)
Outputs([{"type": "http", "url": "http://x", "format": "hec"}], DATA).send([one])
outputs_module.post = real_post
hec = json.loads(sent[0])
assert hec["sourcetype"] == "eyehound" and hec["event"]["key"] == "k" and abs(hec["time"] - time.time()) < 120
assert state.items("r-group")[f"{D}5|GenericAll|CORP.LOCAL"]["item"]["target_count"] == 3
# one tenant: Entra objects go to it without asking the graph; a tenant not collected is "(not collected)"
scanner.domains, scanner.tenants, scanner.tenant_ids = {"CORP.LOCAL"}, {"TEN1": "TENANT ONE"}, {}
assert scanner.place({"object": {"kind": "AZGroup", "objectid": "G1", "name": "G@PHANTOMCORP"}}) == "TENANT ONE"
assert scanner.place({"object": {"kind": "AZRole", "objectid": "R@TEN9", "name": "R@X"}}) == "(not collected)"
# an edge into a Domain node (DCSync, ESC...) goes to that domain, even from an unresolved SID
assert scanner.place({"source": {"kind": "Base", "objectid": D + "99", "name": D + "99"}, "edge": "DCSync",
                      "target": {"kind": "Domain", "objectid": "S-1-5-21-1", "name": "CORP.LOCAL"}}) == "CORP.LOCAL"
assert environment({"label": "CORP.LOCAL", "kind": "Domain"}) == "CORP.LOCAL"
QUERIES.clear()
scanner.fetch_tenant_ids({"k": {"object": {"kind": "AZGroup", "objectid": "G1"}}})
assert not QUERIES
# --- an output down: it keeps what it missed and gets it first, in order, once it is back; chunks of 500 per POST
box = tempfile.mkdtemp()
calls, down = [], [True]
def fake_post(url, body, headers, insecure=False):
    if down[0] and len(calls) >= 1:
        raise OSError("connection refused")
    calls.append([json.loads(line).get("key") for line in body.decode().split("\n")])
real_post, outputs_module.post = outputs_module.post, fake_post
evs = [make_event("item_appeared", {"id": 1, "data_as_of": None}, {"id": "r"}, {"key": f"k{n}"}) for n in range(700)]
evs.append(make_event("item_present", {"id": 1, "data_as_of": None}, {"id": "r"}, {"key": "present"}))
out = Outputs([{"type": "http", "url": "http://x", "emit": "all"}], box)
fails = out.send(evs)                                    # first chunk of 500 goes, the second fails
assert len(calls) == 1 and len(calls[0]) == 500 and "200 events kept" in fails[0], fails
down[0] = False
assert out.send([make_event("item_appeared", {"id": 2, "data_as_of": None}, {"id": "r"}, {"key": "new"})]) == []
assert calls[1] == [f"k{n}" for n in range(500, 700)] + ["new"]       # the late ones first, item_present not kept
assert not os.listdir(os.path.join(box, "outbox"))
# no new analysis: the watch still retries what waits in the outbox, with no new event
down[0] = True
out.send([make_event("item_appeared", {"id": 3, "data_as_of": None}, {"id": "r"}, {"key": "late"})])
down[0] = False
assert out.send([]) == [] and calls[-1] == ["late"]
assert not os.listdir(os.path.join(box, "outbox"))
# an output given another address does not get what was kept for the old one: it stays in the outbox
down[0] = True
out.send([make_event("item_appeared", {"id": 4, "data_as_of": None}, {"id": "r"}, {"key": "for-a"})])
down[0] = False
calls.clear()
assert Outputs([{"type": "http", "url": "http://b", "emit": "all"}], box).send([]) == [] and not calls
assert len(os.listdir(os.path.join(box, "outbox"))) == 1
shutil.rmtree(os.path.join(box, "outbox"))
# a webhook resumes after the last message it sent, never twice the same one
calls.clear(); down[0] = True
hook = Outputs([{"type": "webhook", "url": "http://x"}], box)
hook.send(evs[:3])
down[0] = False
hook.send([])
assert len(calls) == 3
# more than MAX_PENDING: the oldest go
outputs_module.MAX_PENDING, down[0] = 2, True
calls.clear(); calls.append(["first"])
assert "2 events kept, sent again at the next check, 1 oldest dropped" in Outputs(
    [{"type": "http", "url": "http://x"}], tempfile.mkdtemp()).send(evs[:3])[0]
outputs_module.MAX_PENDING, outputs_module.post = 20000, real_post
# a redirect is an error (the token and the events would go to another address, the POST turned into a GET)
class Redirect(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_POST(self):
        self.send_response(302); self.send_header("Location", "http://127.0.0.1:1/x"); self.end_headers()
    do_GET = do_POST
rsrv = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
threading.Thread(target=rsrv.serve_forever, daemon=True).start()
try:
    outputs_module.post(f"http://127.0.0.1:{rsrv.server_address[1]}/", b"x", {"Authorization": "t"})
    raise AssertionError("redirect followed")
except urllib.error.HTTPError as e:
    assert e.code == 302
rsrv.shutdown()
# an event lists at most EVENT_TARGETS targets, target_count keeps the total
many = make_event("item_appeared", {"id": 1, "data_as_of": None}, {"id": "r"},
                  {"key": "k", "source": {"name": "A", "objectid": "1"}, "edge": "CanRDP",
                   "targets": [{"name": f"PC{n}", "objectid": str(n)} for n in range(250)], "target_count": 250})
assert len(many["targets"]) == 100 and many["target_count"] == 250
# --- counts rules: one row per domain, exact (no cap), nothing stored per object; the report shows the change
assert counts([{"key": "environment", "value": "A"}, {"key": "count", "value": 3},
               {"key": "environment", "value": "B"}, {"key": "count", "value": 0}]) == {"A": 3, "B": 0}
good = {"id": "x-1", "name": "x", "kind": "posture", "items": "counts",
        "cypher": "MATCH (n:User) RETURN n.domain AS environment, count(n) AS count"}
assert not check_rule(good, "f")
assert any("needs kind: posture" in p for p in check_rule(dict(good, kind="alert"), "f"))
assert any("AS environment" in p for p in check_rule(dict(good, cypher="MATCH (n) RETURN n"), "f"))
assert any("exclude does not apply" in p for p in check_rule(dict(good, exclude=[{"key": "k", "reason": "r"}]), "f"))
crules, cconf, cdata = tempfile.mkdtemp(), tempfile.mkdtemp(), tempfile.mkdtemp()
write(os.path.join(crules, "r-count.yaml"), """id: r-count
name: Counted
kind: posture
items: counts
cypher: |
  MATCH (n:User) // counts
  WHERE {{fresh_node}}
  RETURN n.domain AS environment, count(n) AS count
""")
WORLD["counts"] = [("corp.local", 120000), ("OLD.LOCAL", 3), (None, 2), ("ten1", 4)]   # ten1: an Entra tenant id
WORLD["tenants"] = [("TEN1", "TENANT ONE", True)]
cstate = State(os.path.join(cdata, "eyehound.db"))
counter = Scanner(eh, Config(crules, cconf, cdata), cstate, cdata)
run, csum, cevents, _ = counter.run("2026-12-01T00:00:00Z")
assert csum["r-count"]["status"] == "baseline" and csum["r-count"]["count"] == 120009, csum
assert any("// counts" in q and "WHERE true" in q for q in QUERIES)     # {{fresh_node}} rendered (no dates: true)
assert csum["r-count"]["by_environment"] == {"CORP.LOCAL": 120000, "(not collected)": 3, "(unknown)": 2,
                                             "TENANT ONE": 4}
assert not cstate.items("r-count") and [e["event"] for e in cevents] == ["run_metrics"]
WORLD["counts"] = [("CORP.LOCAL", 119990)]
run, csum, cevents, _ = counter.run("2026-12-02T00:00:00Z")
assert csum["r-count"]["status"] == "ok" and csum["r-count"]["count"] == 119990
d = report.embedded(report.build(run, csum, counter.config, cstate, counter.changes, [])["report.html"])
count_rule = [r for r in d["rules"] if r["id"] == "r-count"][0]
assert count_rule["counts"] and not count_rule["items"] and count_rule["by_env"]["CORP.LOCAL"] == 119990
assert [c for _, c in count_rule["history"]["*"]][-2:] == [120009, 119990]
# a collector naming the objects with the domain's short name (RustHound-CE): counts and items go to the Domain node's
# name, read from the domain's own children
WORLD["aliases"] = [("corp.local", "corp"), ("CORP.LOCAL", "EMEA.LOCAL")]   # a collected name is never an alias
WORLD["counts"] = [("CORP", 119980), ("corp.local", 5)]
run, csum, cevents, _ = counter.run("2026-12-03T00:00:00Z")
assert counter.aliases == {"CORP": "CORP.LOCAL"}
assert csum["r-count"]["by_environment"] == {"CORP.LOCAL": 119985}, csum["r-count"]
assert counter.place({"object": {"kind": "User", "objectid": D + "1", "name": "ALICE@CORP"}}) == "CORP.LOCAL"
assert counter.place({"object": {"kind": "Computer", "objectid": D + "2", "name": "PC1.CORP"}}) == "CORP.LOCAL"
assert counter._env_name("corp") == "CORP.LOCAL" and counter._env_name("TEN1") == "TENANT ONE"
stale = counter.stale_domains(7, {"CORP": "2026-01-02T00:00:00Z", "CORP.LOCAL": "2026-01-01T00:00:00Z"})
assert list(stale) == ["CORP.LOCAL"] and stale["CORP.LOCAL"]["last_collected"].startswith("2026-01-02"), stale
WORLD["aliases"] = []
assert [c for _, c in count_rule["history"]["CORP.LOCAL"]][-2:] == [120000, 119990]
# a rule of one's own as a trend curve (report.trends): an unknown id is left out
counter.config.settings["report"]["trends"] = ["r-count", "not-a-rule"]
assert report.embedded(report.build(run, csum, counter.config, cstate, counter.changes, [])["report.html"])["trends"] == ["r-count"]
WORLD["counts"] = []                                    # no row at all (BloodHound answers 404): zero, not a failure
run, csum, _, _ = counter.run("2026-12-03T00:00:00Z")
assert csum["r-count"]["status"] == "ok" and csum["r-count"]["count"] == 0
# control_edges: the traversable edges minus the ones that only nest groups
class Edges:
    def traversable_edges(self):
        return ["AdminTo", "MemberOf", "GenericAll", "ClaimSpecialIdentity"]
b = {}
edge_builtins(Edges(), "MATCH (h)-[:{{control_edges}}]->()", b)
assert b["control_edges"] == ["AdminTo", "GenericAll"] and len(b["traversable_edges"]) == 4
assert render({"cypher": "{{control_edges}}"}, b) == "AdminTo|GenericAll"
b = {}
edge_builtins(Edges(), "MATCH (n) RETURN n", b)
assert not b                                            # not asked, not fetched
# --- outputs set in eyehound.env, no YAML needed
from eyehound_scanner.config import env_outputs
assert env_outputs({}) == []
got = env_outputs({"XSIAM_URL": "https://x", "SPLUNK_HEC_URL": "https://s", "WEBHOOK_URL": "https://w",
                   "EVENTS_FILE": "events.ndjson", "XSIAM_TOKEN": "t"})
assert [o["type"] for o in got] == ["http", "http", "webhook", "file"] and got[1]["format"] == "hec"
assert got[0]["token_env"] == "XSIAM_TOKEN" and got[3]["path"] == "events.ndjson"
os.environ["WEBHOOK_URL"] = "https://hook"
_, rules_env, problems_env, _ = resolve(shipped.defaults, {"global": {}})
settings_env, _, _, _ = resolve(shipped.defaults, {"global": {"outputs": [{"type": "file", "path": "x.ndjson"}]}})
assert [o["type"] for o in settings_env["outputs"]] == ["file", "webhook"] and not problems_env
del os.environ["WEBHOOK_URL"]
# a Splunk token given bare gets its "Splunk " prefix
from eyehound_scanner import outputs as outputs_module
sent = []
real_post = outputs_module.post
outputs_module.post = lambda url, body, headers, insecure=False, timeout=30: sent.append(headers)
os.environ["HEC_T"] = "abc"
Outputs([{"type": "http", "url": "http://x", "format": "hec", "token_env": "HEC_T"}], tempfile.mkdtemp()).send(
    [{"event": "item_appeared", "time": "2026-12-01T00:00:00Z"}])
os.environ["HEC_T"] = "Splunk abc"
Outputs([{"type": "http", "url": "http://x", "format": "hec", "token_env": "HEC_T"}], tempfile.mkdtemp()).send(
    [{"event": "item_appeared", "time": "2026-12-01T00:00:00Z"}])
outputs_module.post = real_post
assert [h["Authorization"] for h in sent] == ["Splunk abc", "Splunk abc"]
# the old http: key is gone (REPORT_TOKEN in eyehound.env), rules: holds the changes to our rules
from eyehound_scanner.config import check_global
assert any("unknown key 'http'" in p for p in check_global({"http": {"port": 1}}))
assert any("rules must be a mapping" in p for p in check_global({"rules": [1]}))

# --- console lines: scan (nuclei style) and watch (changes only)
from eyehound_scanner import console
import base64, urllib.parse
r = {"id": "r-x", "severity": "high", "name": "X", "remediation": "do it"}
edge_item = {"text": "A -[GenericAll]-> B", "edge": "GenericAll", "source": {"objectid": "S-1-5-21-1-500"},
             "targets": [{"objectid": "S-1-5-21-1-512"}], "severity": "critical",
             "exposure": {"percent": 81.818}, "severity_reason": "exposure 81.82 %"}
assert console.finding_line(r, edge_item) == "[critical] [r-x] A -[GenericAll]-> B  exposure 81.8 %"
assert console.finding_line(r, {"text": "U@X"}) == "[high] [r-x] U@X"
assert "\033[" in console.finding_line(r, {"text": "U@X"}, color=True)
lines = console.details(r, edge_item, "https://bh.corp/")
assert lines[0].strip() == "rule: X" and any("why: exposure" in l for l in lines)
link = [l for l in lines if "open:" in l][0].split("open: ")[1]
assert link.startswith("https://bh.corp/ui/explore?searchType=cypher&exploreSearchTab=cypher&cypherSearch=")
query = base64.b64decode(urllib.parse.unquote(link.split("cypherSearch=")[1])).decode()
assert query == 'MATCH p=(s)-[:GenericAll]->(t) WHERE s.objectid = "S-1-5-21-1-500" AND t.objectid IN ["S-1-5-21-1-512"] RETURN p'
assert console.item_cypher({"object": {"objectid": "X\"Y"}}) == 'MATCH (n) WHERE n.objectid = "X\\"Y" RETURN n'
assert console.item_cypher(dict(edge_item, edge="Generic All")) is None            # never an odd edge name in Cypher
assert console.explore_url(None, edge_item) is None
assert console.count_line({"id": "r-c"}, {"B.LOCAL": 1200, "A.LOCAL": 3}) == "[count] [r-c] A.LOCAL 3 | B.LOCAL 1,200"
ev = {"event": "item_escalated", "severity": "critical", "rule": {"id": "r-x"}, "text": "A", "previous_severity": "high",
      "exposure": {"percent": 96.0}}
assert console.change_line(ev) == "[escalated] [critical] [r-x] A  exposure 96.0 %  (was high)"
assert console.change_line({"event": "item_present"}) is None and console.change_line({"event": "run_metrics"}) is None
assert console.rank("critical") < console.rank("high") < console.rank("info") < console.rank("nope")

# --- the scan command: every finding on stdout, nothing kept, nothing sent
import argparse, contextlib, io
from eyehound_scanner import __main__ as cli
cli.RULES_DIR, cli.CONFIG_DIR = RULES, CONF
os.environ.update(BH_URL=BH_URL, BH_TOKEN_ID=signing.TOKEN_ID, BH_TOKEN_KEY=signing.TOKEN_KEY)


def scan_cmd(**kw):
    args = argparse.Namespace(**{"severity": None, "rules": None, "verbose": False, "json": False, "csv": False,
                                 "html": False, "no_color": True, **kw})
    out, err = io.StringIO(), io.StringIO()
    POSTS.clear()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.scan(args)
    return code, out.getvalue(), err.getvalue()


before = os.listdir(DATA)
code, out, err = scan_cmd()
assert code == 0 and "findings" in err and not POSTS                       # no output got anything
assert os.listdir(DATA) == before                                          # the watch's data untouched
assert out and all(l.startswith("[") for l in out.splitlines() if l), out
sevs = [l.split("]")[0][1:] for l in out.splitlines() if l and not l.startswith("[count]")]
assert sevs == sorted(sevs, key=console.rank)                              # worst first
code, out_json, _ = scan_cmd(json=True)
assert all(json.loads(l)["event"] == "finding" for l in out_json.splitlines())
code, out_csv, _ = scan_cmd(csv=True)
assert out_csv.startswith("﻿rule_id,")
code, out_html, _ = scan_cmd(html=True)
assert "<title>EyeHound" in out_html
code, _, err = scan_cmd(rules="not-a-rule")
assert code == 2 and "unknown rule" in err
code, _, err = scan_cmd(severity="urgent")
assert code == 2 and "severity" in err
code, out_one, _ = scan_cmd(rules="r-alert", severity="moderate,high,critical,low,info")
assert out_one and all("[r-alert]" in l for l in out_one.splitlines() if l)

# --- watch logs what changed, one line each, and a baseline line per new rule
records = []
handler = logging.Handler()
handler.emit = lambda rec: records.append(rec.getMessage())
logging.getLogger("eyehound.scanner").addHandler(handler)
logging.getLogger("eyehound.scanner").setLevel(logging.INFO)
cli.DATA_DIR = DATA
WORLD["alert"] = WORLD["alert"] + [user(77, "NEWUSER")]
cli.scan_once(scanner, config, state)
logging.getLogger("eyehound.scanner").removeHandler(handler)
logging.getLogger("eyehound.scanner").setLevel(logging.NOTSET)
assert any(m.startswith("[new] [") and "NEWUSER" in m for m in records), records
assert any(m.startswith("run ") and "changes" in m for m in records)
# --- a data folder the container user cannot write: a clear error, not a traceback
from eyehound_scanner.__main__ import writable
locked = tempfile.mkdtemp()
os.chmod(locked, 0o500)
assert writable(DATA) and (os.getuid() == 0 or not writable(locked))
os.chmod(locked, 0o700)
# --- validate --live renders every built-in, {{fresh_node}} included
QUERIES.clear()
out = io.StringIO()
with contextlib.redirect_stdout(out):
    code = cli.validate(Config(crules, cconf, cdata), True)
assert code == 0 and "ok      r-count" in out.getvalue(), out.getvalue()
assert any("// counts" in q and "WHERE true" in q for q in QUERIES)
# --- a run stopped before its events left (container restarted): the state is as it was, the next run sends them
import eyehound_scanner.scan as scan_module
class Stopped(Exception):
    pass
class StopOutputs:
    def __init__(self, *args):
        pass
    def send(self, events):
        raise Stopped()
before = set(state.items("r-alert"))
assert f"{D}913" not in before
WORLD["alert"] = WORLD["alert"] + [user(913, "NEWCOMER")]
WORLD["as_of"] = "2026-12-20T08:00:00Z"
real_outputs, scan_module.Outputs = scan_module.Outputs, StopOutputs
try:
    scanner.run()
    raise AssertionError("not stopped")
except Stopped:
    pass
scan_module.Outputs = real_outputs
assert set(state.items("r-alert")) == before
summary, events, failures = scan()
assert any(e["event"] == "item_appeared" and "NEWCOMER" in e.get("text", "") for e in events), kinds(events)
# --- a rule that failed gets the same analysis again, twice at most
retry = State(os.path.join(tempfile.mkdtemp(), "r.db"))
for n in range(4):
    rid = retry.start_run("t", "A1", "1", "9", None)
    retry.rule_run(rid, "x", "failed", "timeout")
    retry.end_run(rid, "t", "done")
    assert retry.retry_failed("A1", 2) == (n < 2), n
rid = retry.start_run("t", "A2", "1", "9", None)
retry.rule_run(rid, "x", "ok")
retry.end_run(rid, "t", "done")
assert not retry.retry_failed("A2", 2)
# --- a new rule held back by new_rules: disabled stays new until enabled
retry.rule_run(rid, "held", "disabled", "new rule, new_rules: disabled")
retry.rule_run(rid, "off", "disabled", None)
assert "held" not in retry.seen_rules() and {"x", "off"} <= retry.seen_rules()
# --- a change of params or items rebuilds the baseline, like a cypher change
from eyehound_scanner.rules import cypher_hash
plain = {"cypher": "MATCH (n) RETURN n"}
assert cypher_hash(plain) != cypher_hash(dict(plain, params={"days": 90})) != cypher_hash(dict(plain, params={"days": 60}))
assert cypher_hash(plain) != cypher_hash(dict(plain, items="edges")) and cypher_hash(plain) == cypher_hash(dict(plain, items="nodes"))
# --- values of a wrong shape are refused, never a crash
assert any("requires.kinds must be a list" in p for p in check_rule(
    {"id": "x-1", "name": "x", "cypher": "MATCH (n) RETURN n", "requires": {"kinds": 5}}, "f"))
from eyehound_scanner.config import check_global
assert any("insecure must be true or false" in p for p in check_global(
    {"outputs": [{"type": "http", "url": "https://x", "insecure": "false"}]}))
print("scanner ok")
