import json
import os
import re
import sys
import tarfile
import tempfile
import types

# loads the built Splunk SOAR app (dist/splunk_soar/eyehound.tgz) with small phantom stubs (same names as the real ones)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TGZ = os.path.join(ROOT, "dist", "splunk_soar", "eyehound.tgz")
with tarfile.open(TGZ) as tar:
    members = tar.getmembers()
    # one top folder, each folder's own entry before its files (SOAR refuses the app without it)
    assert members[0].name == "eyehound" and members[0].isdir(), members[0].name
    assert all(m.name.startswith("eyehound/") for m in members[1:]), [m.name for m in members]
    folders = [m.name for m in members if m.isdir()]
    assert all(m.name.rsplit("/", 1)[0] in folders for m in members[1:]), "a file before its folder entry"
    files = {m.name.split("/", 1)[1]: tar.extractfile(m).read() for m in members if m.isfile()}
assert files["eyehound.py"].decode() == open(os.path.join(ROOT, "eyehound.py")).read(), "dist is stale: run build.py"
for name in ("eyehound_connector.py", "eyehound_view.py", "views/eyehound.html"):
    assert files[name].decode() == open(os.path.join(ROOT, "integrations", "splunk_soar", name)).read(), \
        "dist is stale: run build.py"
APP = json.loads(files["eyehound.json"])
assert APP["main_module"] in files and APP["logo"] in files and APP["logo_dark"] in files
assert re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", APP["appid"])

APP_SUCCESS, APP_ERROR = True, False
STATE = {"action": "", "config": {}, "results": [], "progress": []}


class ActionResult:
    def __init__(self, param=None):
        self.param, self.data, self.summary, self.status, self.message = param or {}, [], {}, None, ""

    def add_data(self, item):
        self.data.append(item)

    def update_summary(self, summary):
        self.summary.update(summary)
        return self.summary

    def get_summary(self):
        return self.summary

    def get_data(self):
        return self.data

    def get_param(self):
        return self.param

    def get_status(self):
        return self.status

    def get_message(self):
        return self.message

    def set_status(self, status, message="", exception=None):
        self.status, self.message = status, message
        return status


class BaseConnector:
    def __init__(self):
        self.status = None

    def get_config(self):
        return STATE["config"]

    def get_action_identifier(self):
        return STATE["action"]

    def add_action_result(self, result):
        STATE["results"].append(result)
        return result

    def save_progress(self, message, *args):
        STATE["progress"].append(message)

    def debug_print(self, *args):
        pass

    def set_status(self, status, message="", exception=None):
        self.status, self.message = status, message
        return status


phantom = types.ModuleType("phantom")
for name, attrs in (("app", {"APP_SUCCESS": APP_SUCCESS, "APP_ERROR": APP_ERROR}),
                    ("action_result", {"ActionResult": ActionResult}),
                    ("base_connector", {"BaseConnector": BaseConnector})):
    module = types.ModuleType(f"phantom.{name}")
    module.__dict__.update(attrs)
    setattr(phantom, name, module)
    sys.modules[f"phantom.{name}"] = module
sys.modules["phantom"] = phantom

# like the platform: the app folder is on the path, the library is a module next to the connector
APPDIR = tempfile.mkdtemp()
for name, data in files.items():
    os.makedirs(os.path.dirname(os.path.join(APPDIR, name)), exist_ok=True)
    with open(os.path.join(APPDIR, name), "wb") as f:
        f.write(data)
sys.path.insert(0, APPDIR)
import eyehound_connector as connector_module      # noqa: E402
import eyehound                                    # noqa: E402
import eyehound_view                               # noqa: E402
assert eyehound.__file__.startswith(APPDIR)

# the app JSON and the connector agree: one handler per action, the parameters it reads are the declared ones
source = open(os.path.join(APPDIR, "eyehound_connector.py")).read()
for act in APP["actions"]:
    handler = re.search(rf"    def _handle_{act['identifier']}\(self.*?(?=\n    def |\ndef )", source, re.S)
    assert handler, f"no handler for {act['identifier']}"
    used = set(re.findall(r'param\.get\("(\w+)"', handler.group(0)))
    if "self._objects(" in handler.group(0):
        used |= {"identifier", "kind", "max_objects"}
    assert used == set(act["parameters"]), (act["identifier"], used, set(act["parameters"]))
    paths = [o["data_path"] for o in act["output"]]
    assert len(paths) == len(set(paths)), f"duplicate data path in {act['identifier']}"
    for name in act["parameters"]:
        assert f"action_result.parameter.{name}" in paths or act["type"] == "test"
assert set(APP["configuration"]) == set(re.findall(r'config(?:\.get\(|\[)"(\w+)"', source))

# fake library calls: what each action does with them, not BloodHound
D = "S-1-5-21-1-"
ALICE = {"name": "ALICE@CORP.LOCAL", "objectid": D + "1105", "kind": "user", "domain": "CORP.LOCAL",
         "tier_zero": False, "matched_on": "short_name", "properties": {"enabled": True}}
ALICE2 = dict(ALICE, name="ALICE@OTHER.LOCAL", objectid="S-1-5-21-2-1105", domain="OTHER.LOCAL")
LAPTOP = {"name": "ALICE-LAPTOP.CORP.LOCAL", "objectid": D + "2174", "kind": "computer", "domain": "CORP.LOCAL",
          "tier_zero": False, "matched_on": "short_name", "properties": {}}
GROUP = {"name": "ALL USERS@TENANT", "objectid": "1BC42452-BCF8-44F8-99EC-C0619C69364A", "kind": "azgroup",
         "domain": None, "tier_zero": False, "matched_on": "name", "properties": {}}
RESOLVE = {"alice": [ALICE, ALICE2], "alice-laptop": [LAPTOP], "all users@tenant": [GROUP], "nobody": [],
           "both": [ALICE, LAPTOP]}
PATH = {"exists": True, "scope": "same_domain", "path": {"length": 1, "text": "A -[HasSession]-> B (Tier Zero)",
                                                          "hops": []},
        "default_group_path": None, "skipped": None, "error": None}
CALLS = []
EH = connector_module.EyeHound


def fake_resolve(self, identifier, kind=None):
    if not identifier:
        raise ValueError("identifier must be 1 to 256 characters")
    return [o for o in RESOLVE.get(identifier.lower(), []) if kind in (None, o["kind"])]


EH.resolve = fake_resolve
EH.summary = lambda self, obj, identities=True, timeout=60, limit=500: CALLS.append(("summary", obj["name"], identities, limit)) or \
    {"name": obj["name"], "objectid": obj["objectid"], "kind": obj["kind"], "errors": {}}
EH.path_to_tier0 = lambda self, obj, timeout=60: PATH if obj["kind"] == "computer" else \
    {"exists": True, "scope": None, "path": None, "default_group_path": None, "skipped": "tier_zero", "error": None}
EH.relations = lambda self, obj, names=None, limit=500: CALLS.append(("relations", names, limit)) or \
    {"sessions": {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None}}
EH.identities = lambda self, obj: [
    {"name": "ADM-ALICE@CORP.LOCAL", "objectid": D + "3001", "kind": "user", "domain": "CORP.LOCAL",
     "tier_zero": True, "confidence": "low", "reason": "name_variant", "evidence": "ADM-ALICE@CORP.LOCAL",
     "collected": True, "properties": {"x": 1}}]
EH.footprint = lambda self, identifier, kind=None, strict=False, limit=200: CALLS.append(("footprint", strict, limit)) \
    or [dict(LAPTOP, match_type="word", matches=[{"field": "name", "value": LAPTOP["name"], "type": "word"}])]
EH.health = lambda self: {"id": "x"}
CONFIG = {"base_url": "https://bh.corp", "token_id": "id", "token_key": "key", "verify_server_cert": False,
          "timeout": 30}


def run(action, param=None, config=None):
    STATE.update(action=action, config=config or CONFIG, results=[], progress=[])
    c = connector_module.EyeHoundConnector()
    if not c.initialize():
        return c
    c.handle_action(param or {})
    return STATE["results"][0]


# asset settings
c = connector_module.EyeHoundConnector()
STATE["config"] = CONFIG
os.environ["HTTPS_PROXY"] = "http://proxy:3128"
assert c.initialize() and c._eh.timeout == 30
handlers = {type(h).__name__: h for h in c._eh.opener.handlers}
assert handlers["HTTPSHandler"]._context.verify_mode == 0 and handlers["ProxyHandler"].proxies["https"] == "http://proxy:3128"
del os.environ["HTTPS_PROXY"]
bad = run("resolve", {"identifier": "alice"}, dict(CONFIG, token_key=""))
assert bad.status is APP_ERROR and bad.message.startswith("EyeHound: ")

r = run("test_connectivity")
assert r.status and r.message == "Test Connectivity Passed" and STATE["progress"][-1] == "Test Connectivity Passed"

# resolve: every match, properties only on request
r = run("resolve", {"identifier": "alice"})
assert r.status and [d["domain"] for d in r.data] == ["CORP.LOCAL", "OTHER.LOCAL"] and "properties" not in r.data[0]
assert list(r.data[0]) == ["name", "objectid", "kind", "domain", "tier_zero", "matched_on"]
assert r.summary == {"objects": 2} and r.message == "2 object(s)"
assert run("resolve", {"identifier": "alice", "properties": True}).data[0]["properties"] == {"enabled": True}
r = run("resolve", {"identifier": "nobody"})
assert r.status and r.data == [] and r.message == "No BloodHound object found for nobody"

# summary: one card per object, max_objects caps and says so
CALLS.clear()
r = run("summary", {"identifier": "alice", "identities": False, "max_objects": 1})
assert r.status and len(r.data) == 1 and CALLS == [("summary", "ALICE@CORP.LOCAL", False, 500)]
CALLS.clear()
run("summary", {"identifier": "alice", "max_objects": 1, "limit": 20})
assert CALLS == [("summary", "ALICE@CORP.LOCAL", True, 20)]
assert r.summary == {"objects": 1, "more_objects": 1} and "1 more match" in r.message
assert run("summary", {"identifier": "alice"}).summary == {"objects": 2, "more_objects": 0}

# identities: accounts only, items without properties
r = run("identities", {"identifier": "both"})
assert r.status and [d["name"] for d in r.data] == ["ALICE@CORP.LOCAL"] and r.message.endswith("1 not an account")
assert list(r.data[0]["identities"][0]) == list(eyehound.IDENTITY_ITEM)

# footprint: the library output plus the object fields
CALLS.clear()
r = run("footprint", {"identifier": "alice", "strict": True, "limit": 5})
assert r.status and CALLS == [("footprint", True, 5)] and r.data[0]["match_type"] == "word"
assert r.data[0]["matches"][0]["field"] == "name" and r.summary == {"objects": 1}

# path: the library output as is, after the object fields
r = run("path_to_tier0", {"identifier": "alice-laptop"})
assert r.status and list(r.data[0]) == ["name", "objectid", "kind", "domain", "tier_zero", "exists", "scope", "path",
                                        "default_group_path", "skipped", "error"]
assert r.summary == {"objects": 1, "more_objects": 0, "with_path": 1}

# relations: names split, limit given, kinds without relations left out
CALLS.clear()
r = run("relations", {"identifier": "alice", "relations": "sessions, controllers", "limit": 50})
assert r.status and CALLS[0] == ("relations", ["sessions", "controllers"], 50) and len(r.data) == 2
r = run("relations", {"identifier": "all users@tenant"})
assert r.status and r.data == [] and "1 with no relation for its kind" in r.message

# errors: bad input and BloodHound errors fail the action with the reason, never a crash
r = run("relations", {"identifier": "alice", "limit": 0})
assert r.status is APP_ERROR and "must be 1 or more" in r.message
r = run("resolve", {"identifier": ""})
assert r.status is APP_ERROR and "identifier" in r.message
EH.health = lambda self: (_ for _ in ()).throw(eyehound.BloodHoundError(401, "GET", "/api/v2/self", "bad"))
r = run("test_connectivity")
assert r.status is APP_ERROR and "HTTP 401" in r.message and "API token" in r.message
EH.health = lambda self: 1 / 0
assert "ZeroDivisionError" in run("test_connectivity").message
assert "not implemented" in run("nope").message

# the custom view: every action but test connectivity uses it, and it draws each action's results
assert {a["render"]["view"] for a in APP["actions"] if a["type"] != "test"} == {"eyehound_view.display"}
assert set(eyehound_view.CARDS) == {a["action"] for a in APP["actions"] if a["type"] != "test"}
EH.health = lambda self: {"id": "x"}
CARD = {"name": "ALICE@CORP.LOCAL", "objectid": D + "1105", "kind": "user", "domain": "CORP.LOCAL", "tier_zero": False,
        "path_to_tier0": {"exists": True, "scope": "same_domain", "length": 1, "text": "ALICE -[AdminTo]-> DC <b>",
                          "hops": [], "default_group_via": None, "skipped": None, "error": None},
        "relations": {"sessions": {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None},
                      "memberships": {"count": 501, "truncated": True, "skipped": None, "error": None,
                                      "items": [{"name": f"G{n:03}", "objectid": D + str(5000 + n), "kind": "group",
                                                 "tier_zero": False} for n in range(25)]}},
        "risk_flags": ["pwdneverexpires"],
        "identities": [{"name": "ADM-ALICE@CORP.LOCAL", "objectid": D + "3001", "kind": "user", "domain": "CORP.LOCAL",
                        "tier_zero": True, "confidence": "low", "reason": "name_variant", "evidence": "x",
                        "collected": True}],
        "related": [{"name": "ALICE-LAPTOP", "objectid": D + "2174", "kind": "computer", "tier_zero": False,
                     "confidence": "certain", "links": ["AdminTo"], "match": {"field": "name", "value": "ALICE-LAPTOP",
                                                                              "type": "word"}}],
        "data_as_of": "2026-11-29T21:12:07Z", "errors": {"identities": "timeout"}}
EH.summary = lambda self, obj, identities=True, timeout=60, limit=500: dict(CARD, name=obj["name"])
views = {}
for label, ident, param in (("summary", "summary", {"identifier": "alice"}),
                            ("path", "path_to_tier0", {"identifier": "alice-laptop"}),
                            ("relations", "relations", {"identifier": "alice"}),
                            ("identities", "identities", {"identifier": "alice"}),
                            ("resolve", "resolve", {"identifier": "alice"}),
                            ("footprint", "footprint", {"identifier": "alice"}),
                            ("not found", "resolve", {"identifier": "nobody"}),
                            ("failed", "relations", {"identifier": "alice", "limit": 0})):
    name = next(a["action"] for a in APP["actions"] if a["identifier"] == ident)
    context = {}
    assert eyehound_view.display(name, [({}, [run(ident, param)])], context) == "views/eyehound.html"
    views[label] = context["results"]
    assert all("View error" not in str(c) for r in context["results"] for c in r["cards"]), context
summary = views["summary"]
assert len(summary) == 1 and [c["title"] for c in summary[0]["cards"]] == ["ALICE@CORP.LOCAL (user, CORP.LOCAL)",
                                                                           "ALICE@OTHER.LOCAL (user, CORP.LOCAL)"]
card = summary[0]["cards"][0]
assert card["lines"][0] == ("Path to Tier Zero", CARD["path_to_tier0"]["text"]) and \
    ("Errors", "identities: timeout") in card["lines"]
assert [t["title"] for t in card["tables"]] == ["memberships: 501", "Other accounts of the person", "Related objects"]
assert card["tables"][2]["rows"][0][3] == "AdminTo" and card["tables"][1]["rows"][0][5] == "yes"
# a list: 20 rows shown, the rest folded, and how to get all of them
members = card["tables"][0]
assert len(members["rows"]) == 20 and len(members["more_rows"]) == 5 and "limit 501" in members["note"]
assert ("Empty", "sessions") in card["lines"]
assert views["path"][0]["cards"][0]["lines"][0][1] == PATH["path"]["text"]
assert views["not found"][0]["cards"] == [] and "No BloodHound" in views["not found"][0]["message"]
assert views["relations"][0]["failed"] is False
assert [c["lines"] for c in views["relations"][0]["cards"]] == [[("Empty", "sessions")]] * 2
assert views["failed"][0]["failed"] is True and views["failed"][0]["cards"] == []
assert views["resolve"][0]["cards"][0]["tables"][0]["rows"][0][4] == "short_name"
assert views["footprint"][0]["cards"][0]["tables"][0]["rows"][0][2] == "word"
assert views["identities"][0]["cards"][0]["tables"][0]["rows"][0][0] == "ADM-ALICE@CORP.LOCAL"

# the template renders with Django (the engine SOAR uses), when Django is installed; values are escaped
try:
    import django
    from django.conf import settings
    from django import template as django_template
except ImportError:
    django = None
if django:
    tags = types.ModuleType("custom_template")
    tags.register = django_template.Library()
    sys.modules["custom_template"] = tags
    base = tempfile.mkdtemp()
    os.makedirs(os.path.join(base, "widgets"))
    with open(os.path.join(base, "widgets", "widget_template.html"), "w") as f:
        f.write("<h1>{% block title1 %}{% endblock %}</h1>{% block custom_tools %}{% endblock %}"
                "{% block widget_content %}{% endblock %}")
    settings.configure(TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates",
                                   "DIRS": [base, APPDIR], "OPTIONS": {"libraries": {"custom_template": "custom_template"}}}])
    django.setup()
    from django.template.loader import render_to_string
    html = render_to_string("views/eyehound.html", {"results": summary, "title1": "EyeHound"})
    assert "ALICE@CORP.LOCAL (user, CORP.LOCAL)" in html and "Other accounts of the person" in html
    assert "DC &lt;b&gt;" in html and "DC <b>" not in html
    assert "<summary>5 more</summary>" in html and "<td>G024</td>" in html
    html = render_to_string("views/eyehound.html", {"results": views["relations"]})
    assert "<b>Empty</b>: sessions" in html
    html = render_to_string("views/eyehound.html", {"results": views["failed"]})
    assert "eh-failed" in html and "must be 1 or more" in html
print("splunk soar ok")
