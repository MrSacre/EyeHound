import importlib.util
import os
import sys
import types

# loads the built XSIAM integration with small demisto / CommonServerPython stubs (same signatures as the real ones)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILT = os.path.join(ROOT, "dist", "xsiam", "integration-EyeHound.py")
assert open(os.path.join(ROOT, "eyehound.py")).read().strip("\n") in open(BUILT).read(), "dist is stale: run build.py"
assert "\nimage: data:image/png;base64," in open(os.path.join(ROOT, "dist", "xsiam", "integration-EyeHound.yml")).read(), \
    "no logo in the built YAML: run build.py"

STATE = {"command": "", "params": {}, "args": {}, "results": [], "errors": []}
demisto = types.ModuleType("demistomock")
demisto.command = lambda: STATE["command"]
demisto.params = lambda: STATE["params"]
demisto.args = lambda: STATE["args"]
sys.modules["demistomock"] = demisto

csp = types.ModuleType("CommonServerPython")


class CommandResults:
    def __init__(self, outputs_prefix=None, outputs_key_field=None, outputs=None, readable_output=None,
                 raw_response=None):
        self.outputs_prefix, self.outputs_key_field, self.outputs = outputs_prefix, outputs_key_field, outputs
        self.readable_output = readable_output


def tableToMarkdown(name, t, headers=None, removeNull=False):
    rows = t if isinstance(t, list) else [t]
    headers = headers or (list(rows[0]) if rows else [])
    lines = [f"### {name}", "|" + "|".join(headers) + "|", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["|" + "|".join(str(r.get(h, "")) for h in headers) + "|" for r in rows]
    return "\n".join(lines) + "\n"


def argToBoolean(value):
    if isinstance(value, bool):
        return value
    if str(value).lower() in ("true", "yes", "1"):
        return True
    if str(value).lower() in ("false", "no", "0"):
        return False
    raise ValueError("Argument does not contain a valid boolean-like value")


def arg_to_number(arg, arg_name=None, required=False):
    return None if arg in (None, "") else int(arg)


def argToList(arg, separator=","):
    if not arg:
        return []
    return arg if isinstance(arg, list) else [a.strip() for a in str(arg).split(separator) if a.strip()]


csp.CommandResults, csp.tableToMarkdown, csp.argToBoolean = CommandResults, tableToMarkdown, argToBoolean
csp.arg_to_number, csp.argToList = arg_to_number, argToList
csp.handle_proxy = lambda: {"https": "http://proxy:3128"} if STATE["params"].get("proxy") else {}
csp.return_results = lambda r: STATE["results"].append(r)
csp.return_error = lambda message, error="": STATE["errors"].append(message)
csp.__all__ = ["CommandResults", "tableToMarkdown", "argToBoolean", "arg_to_number", "argToList", "handle_proxy",
               "return_results", "return_error"]
sys.modules["CommonServerPython"] = csp

# like the platform: no demistomock / CommonServerPython import in the built code, the names are given to it
assert "import demistomock" not in open(BUILT).read() and "from CommonServerPython" not in open(BUILT).read(), \
    "dev imports left in the built code: run build.py"
spec = importlib.util.spec_from_file_location("EyeHoundIntegration", BUILT)
integration = importlib.util.module_from_spec(spec)
integration.demisto = demisto
for name in csp.__all__:
    setattr(integration, name, getattr(csp, name))
spec.loader.exec_module(integration)
EH = integration.EyeHound

D = "S-1-5-21-1-"
ALICE = {"name": "ALICE@CORP.LOCAL", "objectid": D + "2173", "kind": "user", "domain": "CORP.LOCAL", "tier_zero": False,
         "matched_on": "short_name", "properties": {"enabled": True}}
ALICE2 = dict(ALICE, name="ALICE@OTHER.LOCAL", objectid="S-1-5-21-2-1105", domain="OTHER.LOCAL")
LAPTOP = {"name": "ALICE-LAPTOP.CORP.LOCAL", "objectid": D + "2174", "kind": "computer", "domain": "CORP.LOCAL",
          "tier_zero": False, "matched_on": "short_name", "properties": {}}
GROUP = {"name": "ALL USERS@TENANT", "objectid": "1BC42452-BCF8-44F8-99EC-C0619C69364A", "kind": "azgroup",
         "domain": None, "tier_zero": False, "matched_on": "name", "properties": {}}
RESOLVE = {"alice": [ALICE, ALICE2], "alice-laptop": [LAPTOP], "all users@tenant": [GROUP], "nobody": []}
PATH = {"exists": True, "scope": "same_domain", "default_group_path": None, "skipped": None, "error": None,
        "path": {"length": 1, "text": "ALICE-LAPTOP.CORP.LOCAL -[HasSession]-> ALICE@CORP.LOCAL (Tier Zero)",
                 "hops": [{"name": "ALICE-LAPTOP.CORP.LOCAL", "objectid": D + "2174", "kind": "computer",
                           "tier_zero": False, "edge": "HasSession", "last_seen": "2026-11-25"},
                          {"name": "ALICE@CORP.LOCAL", "objectid": D + "2173", "kind": "user", "tier_zero": True,
                           "edge": None, "last_seen": None}]}}
CALLS = []


def fake_resolve(self, identifier, kind=None):
    if not identifier:
        raise ValueError("identifier must be 1 to 256 characters")
    return [o for o in RESOLVE.get(identifier.lower(), []) if kind in (None, o["kind"])]


def fake_summary(self, obj, identities=True, timeout=60, limit=500):
    CALLS.append(("summary", obj["name"], identities, timeout, limit))
    card = {"name": obj["name"], "objectid": obj["objectid"], "kind": obj["kind"], "domain": obj["domain"],
            "tier_zero": obj["tier_zero"], "risk_flags": ["no_laps"], "data_as_of": "2026-11-26T19:54:56Z",
            "path_to_tier0": {"exists": True, "scope": "same_domain", "length": 1, "default_group_via": None, "skipped": None, "error": None,
                              "text": PATH["path"]["text"], "hops": []},
            "relations": {
                "sessions": {"count": 2, "truncated": False, "skipped": None, "error": None,
                             "items": [{"name": "ALICE@CORP.LOCAL", "objectid": D + "2173", "kind": "user", "tier_zero": False}]},
                "memberships": {"count": 501, "truncated": True, "skipped": None, "error": None,
                                "items": [{"name": f"G{n:03}@CORP.LOCAL", "objectid": D + str(5000 + n), "kind": "group",
                                           "tier_zero": n == 0} for n in range(min(limit, 25))]},
                "controllables": {"count": 0, "truncated": False, "skipped": None, "error": None, "items": [],
                                  "default_group_targets": 33},
                "admin_users": {"count": 0, "truncated": False, "skipped": None, "error": None, "items": []}}}
    if identities and obj["kind"] == "user":
        card["identities"] = [{"name": "ADM-ALICE@CORP.LOCAL", "kind": "user", "domain": "CORP.LOCAL",
                               "confidence": "low", "reason": "name_variant", "tier_zero": False}]
        card["related"] = [{"name": "ALICE-LAPTOP.CORP.LOCAL", "kind": "computer", "confidence": "certain",
                            "links": ["admin", "session"], "match": {"field": "name", "value": "ALICE-LAPTOP", "type": "word"}}]
    return card


EH.resolve = fake_resolve
EH.summary = fake_summary
EH.path_to_tier0 = lambda self, obj, timeout=60: PATH if obj["kind"] == "computer" else \
    {"exists": True, "scope": None, "path": None, "default_group_path": None, "skipped": "tier_zero", "error": None}
EH.relations = lambda self, obj, names=None, limit=500: {
    "sessions": {"count": 2, "truncated": False, "items": [{"name": "ALICE@CORP.LOCAL", "objectid": D + "2173"}]},
    "controllers": {"count": None, "truncated": False, "items": [], "error": "GET ... -> HTTP 500: boom"}}
def fake_identities(self, obj):
    CALLS.append(("identities", obj["name"]))
    return [{"name": "ADM-ALICE@CORP.LOCAL", "objectid": D + "3001", "kind": "user", "domain": "CORP.LOCAL",
             "tier_zero": True, "confidence": "low", "reason": "name_variant", "evidence": "ADM-ALICE@CORP.LOCAL",
             "collected": True, "properties": {"x": 1}}] if obj["name"] == ALICE["name"] else []


EH.identities = fake_identities
EH.footprint = lambda self, identifier, kind=None, strict=False, limit=200: [
    dict(LAPTOP, match_type="word",
         matches=[{"field": "name", "value": LAPTOP["name"], "type": "word"}])]
EH.health = lambda self: {"id": "x"}


def run(command, args=None, params=None):
    STATE.update(command=command, args=args or {}, results=[], errors=[],
                 params=params or {"url": "https://bh.corp", "credentials": {"identifier": "id", "password": "key"}})
    integration.main()
    return STATE["results"][0] if STATE["results"] else None


# test-module, client settings
assert run("test-module") == "ok" and not STATE["errors"]
eh = integration.client({"url": "https://bh.corp", "credentials": {"identifier": "id", "password": "key"},
                         "timeout": "30", "insecure": True, "proxy": True})
STATE["params"] = {"proxy": True}
assert eh.timeout == 30

# resolve: every match, properties only on request
r = run("eyehound-resolve", {"identifier": "alice"})
assert r.outputs_prefix == "EyeHound.Object" and r.outputs_key_field == "objectid"
assert [o["domain"] for o in r.outputs] == ["CORP.LOCAL", "OTHER.LOCAL"] and "properties" not in r.outputs[0]
assert run("eyehound-resolve", {"identifier": "alice", "properties": "true"}).outputs[0]["properties"] == {"enabled": True}
assert run("eyehound-resolve", {"identifier": "nobody"}).outputs is None

# summary: one card per object, never a silent pick; max_objects caps and says so
CALLS.clear()
r = run("eyehound-summary", {"identifier": "alice"})
assert [c["name"] for c in r.outputs] == ["ALICE@CORP.LOCAL", "ALICE@OTHER.LOCAL"] and len(CALLS) == 2
assert "Other accounts of the person" in r.readable_output and "HasSession" in r.readable_output
# lists: the first 20 in the war room, the rest in the context, all of them through eyehound-relations
md = r.readable_output
assert "G019@CORP.LOCAL" in md and "G020@CORP.LOCAL" not in md and len(r.outputs[0]["relations"]["memberships"]["items"]) == 25
assert "5 more in the context (EyeHound.Summary.relations.memberships.items)" in md, md
assert f"`!eyehound-relations identifier={D}1105 relations=memberships limit=501`" in md or "relations=memberships limit=501`" in md
assert "**Empty**: controllables: 0 (+ 33 through large default groups, not listed), admin_users" in md, md
assert CALLS[0][4] == 500
run("eyehound-summary", {"identifier": "alice", "limit": "20"})
assert CALLS[-1][4] == 20
r = run("eyehound-summary", {"identifier": "alice", "max_objects": "1", "identities": "false"})
assert len(r.outputs) == 1 and "1 more object(s)" in r.readable_output and CALLS[-1][2] is False
assert "No BloodHound object" in run("eyehound-summary", {"identifier": "nobody"}).readable_output
assert len(run("eyehound-summary", {"identifier": "alice", "kind": "computer"}).readable_output) > 0

# path: flat fields for playbooks, the full path kept
r = run("eyehound-path-to-tier0", {"identifier": "alice-laptop"})
assert r.outputs[0]["text"].startswith("ALICE-LAPTOP") and r.outputs[0]["length"] == 1 and r.outputs[0]["path"]["hops"]
assert list(r.outputs[0])[5:] == ["exists", "scope", "length", "text", "default_group_via", "default_group_text",
                                  "skipped", "error", "path", "default_group_path"]
assert "the object is Tier Zero" in run("eyehound-path-to-tier0", {"identifier": "alice"}).readable_output

# relations: errors per relation stay visible, Entra groups have none yet
r = run("eyehound-relations", {"identifier": "alice-laptop", "relations": "sessions,controllers"})
assert r.outputs[0]["relations"]["sessions"]["count"] == 2 and "HTTP 500" in r.readable_output
r = run("eyehound-relations", {"identifier": "all users@tenant"})
assert r.outputs == [] and "no relation for this kind" in r.readable_output

# identities, footprint
# identities: one result per account, each with the other accounts of the person
CALLS.clear()
r = run("eyehound-identities", {"identifier": "Alice"})
assert r.outputs_prefix == "EyeHound.Identities" and r.outputs_key_field == ["identifier", "objectid"]
assert [(o["identifier"], o["name"], len(o["identities"])) for o in r.outputs] == [
    ("Alice", "ALICE@CORP.LOCAL", 1), ("Alice", "ALICE@OTHER.LOCAL", 0)]
assert CALLS == [("identities", "ALICE@CORP.LOCAL"), ("identities", "ALICE@OTHER.LOCAL")]
assert r.outputs[0]["identities"][0] == {"name": "ADM-ALICE@CORP.LOCAL", "objectid": D + "3001", "kind": "user",
                                         "domain": "CORP.LOCAL", "tier_zero": True, "confidence": "low",
                                         "reason": "name_variant", "evidence": "ADM-ALICE@CORP.LOCAL", "collected": True}
assert "Other accounts of ALICE@CORP.LOCAL (user)" in r.readable_output
r = run("eyehound-identities", {"identifier": "alice", "max_objects": "1"})
assert len(r.outputs) == 1 and "1 more object(s)" in r.readable_output
r = run("eyehound-identities", {"identifier": "alice-laptop"})
assert r.outputs == [] and "not an account" in r.readable_output
assert "No BloodHound object" in run("eyehound-identities", {"identifier": "nobody"}).readable_output
r = run("eyehound-footprint", {"identifier": "alice", "strict": "true"})
assert r.outputs[0]["match_type"] == "word" and "properties" not in r.outputs[0] and "match_field" not in r.outputs[0]
assert "|ALICE-LAPTOP.CORP.LOCAL|computer|word|name|" in r.readable_output
assert r.outputs[0]["identifier"] == "alice" and r.outputs_key_field == ["identifier", "objectid"]

# errors: bad input and API errors become war room errors, never a traceback
assert run("eyehound-resolve", {"identifier": ""}) is None and "identifier" in STATE["errors"][0]
EH.health = lambda self: (_ for _ in ()).throw(integration.BloodHoundError(401, "GET", "/api/v2/self", "bad sig"))
run("test-module")
assert "HTTP 401" in STATE["errors"][0] and "API token" in STATE["errors"][0]
run("eyehound-nope")
assert "not implemented" in STATE["errors"][0]
EH.footprint = lambda self, *a, **k: 1 / 0                      # a bug in the lib: an error entry, no traceback
run("eyehound-footprint", {"identifier": "alice"})
assert "ZeroDivisionError" in STATE["errors"][0]
print("xsiam ok")
