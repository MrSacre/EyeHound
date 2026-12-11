import json
import os
import pathlib

import yaml

from .rules import (check_rule, fill, check_override, merge, suggest, KINDS, SEVERITIES, ITEMS, GROUPS,
                    BUILTINS)

GLOBAL_KEYS = {"poll_interval", "new_rules", "disabled_categories", "rule_timeout", "max_items", "outputs", "rules",
               "exposure", "stale_domain_days", "freshness_days", "report"}
# the exposure (scanner/REFERENCE.md, "Exposure and severity of the attack paths"): severity from the % of a domain's
# (or forest's) enabled users and computers outside Tier Zero with a path to the holder;
# sessions older than session_max_age days before the newest one left out (0: all); timeout: seconds of the
# walk with holder sets before the plain walk
EXPOSURE_DEFAULTS = {"enabled": True, "critical": 95, "high": 80, "moderate": 40, "minimum": "low",
                     "session_max_age": 7, "timeout": 600, "scope": "forest"}
SCOPES = ("forest", "domain")
# the report's trend curves: "exposure" (exposed accounts) or the id of any rule, at most MAX_TRENDS
REPORT_DEFAULTS = {"trends": ["exposure", "tier-zero-principals", "kerberoastable-users", "users-password-age",
                              "users-inactive"]}
MAX_TRENDS = 8
OUTPUT_TYPES = {"file", "http", "webhook"}
OUTPUT_KEYS = {"type", "emit", "path", "url", "url_env", "token_env", "header", "format", "template", "insecure",
               "gone"}
# outputs set in eyehound.env, no YAML needed: variable holding the URL -> the output
ENV_OUTPUTS = {"XSIAM_URL": {"type": "http", "url_env": "XSIAM_URL", "token_env": "XSIAM_TOKEN"},
               "SPLUNK_HEC_URL": {"type": "http", "format": "hec", "url_env": "SPLUNK_HEC_URL",
                                  "token_env": "SPLUNK_HEC_TOKEN"},
               "WEBHOOK_URL": {"type": "webhook", "url_env": "WEBHOOK_URL"}}
DEFAULTS = {"poll_interval": 300, "new_rules": "enabled", "disabled_categories": [], "rule_timeout": 300,
            "max_items": 5000, "outputs": [], "stale_domain_days": 30,
            "freshness_days": 7}


class ConfigError(ValueError):
    def __init__(self, problems):
        super().__init__("\n".join(problems))
        self.problems = problems


def read_yaml(path, problems):
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f"{path}:{mark.line + 1}" if mark else str(path)
        problems.append(f"{where}: not valid YAML ({getattr(e, 'problem', e)})")
    except OSError as e:
        problems.append(f"{path}: {e.strerror}")
    return None


def rule_files(folder):
    # every .yaml / .yml under the folder, subfolders included (rules/okta/); hidden folders (.git) left out
    folder = pathlib.Path(folder)
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.rglob("*") if p.suffix in (".yaml", ".yml") and p.is_file()
                  and not any(part.startswith(".") for part in p.relative_to(folder).parts))


def rule_problems(rule, path, taken):
    # why this rule cannot be used ([] when it can); taken: the ids already used, id -> file
    if not isinstance(rule, dict):
        return [f"{path}: not a rule"]
    try:
        found = check_rule(rule, path)
    except Exception as e:          # a value of a shape no check expected: the rule is refused, never the scanner
        found = [f"{path}: cannot be read as a rule ({type(e).__name__}: {e})"]
    if not found and rule["id"] in taken:
        found = [f"{path}: id {rule['id']!r} already used by {taken[rule['id']]}"]
    return found


def load_default_rules(folder):
    # the rules in the image (ours, and any a user added before building it). A broken one is left out with a
    # warning: the scanner never stops for one rule
    rules, warnings = {}, []
    for path in rule_files(folder):
        found = []
        rule = read_yaml(path, found)
        found = found or rule_problems(rule, str(path), {rid: r["path"] for rid, r in rules.items()})
        if found:
            warnings.append(f"{'; '.join(found)}. This rule is skipped until the file is fixed.")
            continue
        rules[rule["id"]] = dict(rule, origin="default", path=str(path))
    return rules, warnings


def read_user_files(folder):
    # the raw content of the user's files, kept as is for the last good config; rule files that cannot be read go
    # to broken (path -> problems) instead of problems: one bad rule does not refuse the whole config
    folder = pathlib.Path(folder)
    problems, broken = [], {}
    raw = {"global": {}, "rules": {}}
    if (folder / "eyehound.yaml").exists():
        raw["global"] = read_yaml(folder / "eyehound.yaml", problems) or {}
    for path in rule_files(folder / "rules"):
        name, found = str(path.relative_to(folder)), []
        rule = read_yaml(path, found)
        if found:
            broken[name] = found
        else:
            raw["rules"][name] = rule
    return raw, problems, broken


def pick_rules(rules, broken, last):
    # the user's rules that can run: a broken file falls back to its last good version, or is skipped
    # (a user rule may take the id of one of ours to replace it: resolve() says so)
    good, warnings, taken = {}, [], {}
    # files that ran last time come first: a new file with an id already in use is the one refused
    for path in sorted(set(rules) | set(broken), key=lambda p: (p not in (last or {}), p)):
        found = broken.get(path) or rule_problems(rules[path], path, taken)
        rule = rules.get(path)
        if found:
            old = (last or {}).get(path)
            if old is not None and not rule_problems(old, path, taken):
                rule = old
                warnings.append(f"{'; '.join(found)}. The last valid version of this rule runs until the file is fixed.")
            else:
                warnings.append(f"{'; '.join(found)}. This rule is skipped until the file is fixed.")
                continue
        taken[rule["id"]] = path
        good[path] = rule
    return good, warnings


def check_global(conf, where="eyehound.yaml"):
    problems = []
    if not isinstance(conf, dict):
        return [f"{where}: must be a mapping"]
    for key in conf:
        if key not in GLOBAL_KEYS:
            problems.append(f"{where}: unknown key {key!r}{suggest(key, GLOBAL_KEYS)}")
    for key in ("poll_interval", "rule_timeout", "max_items"):
        if key in conf and (not isinstance(conf[key], int) or isinstance(conf[key], bool) or conf[key] < 1):
            problems.append(f"{where}: {key} must be a whole number above 0")
    v = conf.get("stale_domain_days", 30)
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        problems.append(f"{where}: stale_domain_days must be a whole number of days (0: no warning)")
    v = conf.get("freshness_days", 7)
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        problems.append(f"{where}: freshness_days must be a whole number of days (0: every object and edge counts)")
    if conf.get("new_rules", "enabled") not in ("enabled", "disabled"):
        problems.append(f"{where}: new_rules must be enabled or disabled")
    if not isinstance(conf.get("disabled_categories", []), list):
        problems.append(f"{where}: disabled_categories must be a list")
    outputs = conf.get("outputs") or []
    if not isinstance(outputs, list):
        return problems + [f"{where}: outputs must be a list"]
    for i, out in enumerate(outputs):
        at = f"{where}: outputs[{i}]"
        if not isinstance(out, dict):
            problems.append(f"{at}: must be a mapping")
            continue
        for key in out:
            if key not in OUTPUT_KEYS:
                problems.append(f"{at}: unknown key {key!r}{suggest(key, OUTPUT_KEYS)}")
        if out.get("type") not in OUTPUT_TYPES:
            problems.append(f"{at}: type must be one of {', '.join(sorted(OUTPUT_TYPES))}")
        if out.get("emit", "changes") not in ("changes", "all"):
            problems.append(f"{at}: emit must be changes or all")
        if out.get("type") == "file" and not out.get("path"):
            problems.append(f"{at}: a file output needs a path")
        if out.get("type") in ("http", "webhook") and not (out.get("url") or out.get("url_env")):
            problems.append(f"{at}: needs url or url_env")
        if out.get("format", "ndjson") not in ("ndjson", "hec"):
            problems.append(f"{at}: format must be ndjson or hec")
        for key in ("insecure", "gone"):
            if not isinstance(out.get(key, False), bool):
                problems.append(f"{at}: {key} must be true or false (without quotes)")
    exposure = conf.get("exposure")
    if exposure is not None:
        if not isinstance(exposure, dict):
            problems.append(f"{where}: exposure must be a mapping")
        else:
            for key in exposure:
                if key not in EXPOSURE_DEFAULTS:
                    problems.append(f"{where}: exposure: unknown key {key!r}{suggest(key, set(EXPOSURE_DEFAULTS))}")
            if not isinstance(exposure.get("enabled", True), bool):
                problems.append(f"{where}: exposure: enabled must be true or false")
            for key in ("critical", "high", "moderate"):
                v = exposure.get(key, EXPOSURE_DEFAULTS[key])
                if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 100:
                    problems.append(f"{where}: exposure: {key} must be a percentage (0 to 100)")
            scale = [exposure.get(k, EXPOSURE_DEFAULTS[k]) for k in ("moderate", "high", "critical")]
            if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in scale) and scale != sorted(scale):
                problems.append(f"{where}: exposure: the thresholds must go up: moderate <= high <= critical")
            if exposure.get("minimum", EXPOSURE_DEFAULTS["minimum"]) not in SEVERITIES:
                problems.append(f"{where}: exposure: minimum must be one of {', '.join(SEVERITIES)}")
            v = exposure.get("session_max_age", 7)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                problems.append(f"{where}: exposure: session_max_age must be a whole number of days (0: every session)")
            if exposure.get("scope", EXPOSURE_DEFAULTS["scope"]) not in SCOPES:
                problems.append(f"{where}: exposure: scope must be one of {', '.join(SCOPES)}")
            v = exposure.get("timeout", 600)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                problems.append(f"{where}: exposure: timeout must be a whole number above 0")
    report = conf.get("report")
    if report is not None:
        if not isinstance(report, dict):
            problems.append(f"{where}: report must be a mapping")
        else:
            for key in report:
                if key not in REPORT_DEFAULTS:
                    problems.append(f"{where}: report: unknown key {key!r}{suggest(key, set(REPORT_DEFAULTS))}")
            trends = report.get("trends", [])
            if not isinstance(trends, list) or not all(isinstance(t, str) for t in trends):
                problems.append(f"{where}: report: trends must be a list of rule ids (or exposure)")
            elif len(trends) > MAX_TRENDS:
                problems.append(f"{where}: report: at most {MAX_TRENDS} trends (more is unreadable)")
    if not isinstance(conf.get("rules") or {}, dict):
        problems.append(f"{where}: rules must be a mapping of rule id -> settings")
    return problems


def env_outputs(environ):
    # the outputs whose URL is set in the environment (eyehound.env), on top of the outputs of eyehound.yaml
    found = [dict(out) for name, out in ENV_OUTPUTS.items() if environ.get(name)]
    if environ.get("EVENTS_FILE"):
        found.append({"type": "file", "path": environ["EVENTS_FILE"]})
    return found


def resolve(defaults, raw):
    # defaults + the user's files -> (settings, rules, problems, warnings). Problems make the whole config invalid
    problems, warnings = [], []
    conf = raw.get("global") or {}
    problems += check_global(conf)
    settings = {**DEFAULTS, **(conf if isinstance(conf, dict) else {})}
    settings.pop("rules", None)
    settings["outputs"] = list(settings.get("outputs") or []) + env_outputs(os.environ)
    settings["exposure"] = {**EXPOSURE_DEFAULTS, **(settings.get("exposure") if isinstance(settings.get("exposure"), dict)
                                                    else {})}
    settings["report"] = {**REPORT_DEFAULTS, **(settings.get("report") if isinstance(settings.get("report"), dict)
                                                else {})}

    overrides = conf.get("rules") if isinstance(conf, dict) else None
    overrides = overrides if isinstance(overrides, dict) else {}
    rules = {rid: dict(r) for rid, r in defaults.items()}
    for path, rule in (raw.get("rules") or {}).items():
        if not isinstance(rule, dict):
            problems.append(f"{path}: not a rule")
            continue
        problems += check_rule(rule, path)
        rid = rule.get("id")
        if rid in rules and rules[rid]["origin"] == "default":
            warnings.append(f"{path}: replaces the default rule {rid!r}")
        elif rid in rules:
            problems.append(f"{path}: id {rid!r} already used by {rules[rid]['path']}")
        rules[rid] = dict(rule, origin="user", path=path)
    for rid, override in overrides.items():
        if rid not in rules:
            warnings.append(f"eyehound.yaml: rules: {rid!r} is not a rule (removed or renamed?), ignored")
            continue
        found = check_override(rid, override, "eyehound.yaml: rules")
        problems += found
        if not found:
            rules[rid] = dict(merge(rules[rid], override), origin="overridden" if rules[rid]["origin"] == "default"
                              else rules[rid]["origin"])
            if "enabled" in override:
                rules[rid]["enabled_by_user"] = True
    for rule in rules.values():
        for key in ("name", "description", "remediation"):
            if key in rule:
                rule[key] = fill(rule[key], rule.get("params") or {})
        rule.setdefault("enabled", True)
        rule.setdefault("kind", "alert")
        rule.setdefault("severity", "moderate")
        rule.setdefault("items", "nodes")
        if rule.get("category") in (settings.get("disabled_categories") or []):
            rule["enabled"] = False
            rule["disabled_by"] = "category"
    for rid in settings["report"].get("trends") or []:
        if isinstance(rid, str) and rid != "exposure" and rid not in rules:
            warnings.append(f"eyehound.yaml: report: trends: {rid!r} is not a rule, no curve for it")
    return settings, rules, problems, warnings


class Config:
    """The config in use: the user's files when valid, else the last good one."""

    def __init__(self, rules_dir, config_dir, data_dir):
        self.rules_dir, self.config_dir, self.data_dir = rules_dir, config_dir, pathlib.Path(data_dir)
        self.defaults, self.default_warnings = load_default_rules(rules_dir)
        self.settings, self.rules, self.warnings, self.error = None, None, [], None
        self.rule_files = []          # rule files that could not be used, also in warnings

    def load(self):
        # True when the user's files are used, False when the last good config is kept (self.error says why).
        # A broken rule file never refuses the config: that rule alone falls back or is skipped, with a warning
        last_file = self.data_dir / "last_good_config.json"
        last = json.loads(last_file.read_text()) if last_file.exists() else None
        raw, problems, broken = read_user_files(self.config_dir)
        raw["rules"], skipped = pick_rules(raw["rules"], broken, (last or {}).get("rules"))
        settings, rules, found, warnings = resolve(self.defaults, raw)
        problems += found
        if not problems:
            self.settings, self.rules, self.error = settings, rules, None
            self.rule_files = self.default_warnings + skipped
            self.warnings = self.rule_files + warnings
            self._write(last_file, raw)
            return True
        self.error = problems
        if last:
            settings, rules, _, warnings = resolve(self.defaults, last)
            self.settings, self.rules, self.warnings = settings, rules, self.default_warnings + warnings
            self.rule_files = list(self.default_warnings)
            return False
        raise ConfigError(problems)

    def _write(self, path, doc):
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(doc, indent=1, default=str))
        os.replace(tmp, path)


SCHEMA_URL = "https://json-schema.org/draft/2020-12/schema"
PARAM = {"anyOf": [{"type": "number"}, {"type": "string"}, {"type": "array", "items": {"type": "string"}}],
         "description": "a number, a text or a list of texts"}
EXCLUDE = {"type": "array", "description": "objects or items the rule ignores; a reason is required",
           "items": {"type": "object", "additionalProperties": False, "required": ["reason"],
                     "anyOf": [{"required": ["objectid"]}, {"required": ["key"]}],
                     "properties": {
                         "objectid": {"type": "string", "description": "the object's objectid (SID or GUID)"},
                         "key": {"type": "string", "description": "an item's key, as in its event"},
                         "reason": {"type": "string", "minLength": 1, "description": "why it is accepted"},
                         "until": {"type": "string", "pattern": r"^\d{4}-\d\d-\d\d$",
                                   "description": "the exclusion ends that day (2027-06-30)"}}}}
SETTABLE = {
    "enabled": {"type": "boolean", "description": "run the rule"},
    "severity": {"enum": list(SEVERITIES), "description": "the severity of its findings (an exposure rule raises it "
                                                         "from the exposure)"},
    "params": {"type": "object", "additionalProperties": PARAM,
               "description": "the values its cypher uses as {{name}}"},
    "exclude": EXCLUDE,
    "realert_after": {"type": "string", "pattern": r"^\d+[dh]$",
                      "description": "alert again on a finding still there after this long (30d, 12h)"},
    "max_items": {"type": "integer", "minimum": 1, "description": "items the rule may return"},
}


def schema():
    # the JSON Schema of the two kinds of files of /config, for text editors (completion and errors). The scanner's
    # own checks stay the reference
    name = {"type": "string", "minLength": 1}
    rule = {"$schema": SCHEMA_URL, "title": "EyeHound rule (/config/rules/*.yaml)", "type": "object",
            "additionalProperties": False, "required": ["id", "name", "cypher"],
            "properties": {
                "id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,63}$",
                       "description": "lowercase letters, digits and dashes; prefix yours (custom-...)"},
                "name": dict(name, description="the title shown in the report and the alerts"),
                "kind": {"enum": list(KINDS), "default": "alert",
                         "description": "alert: each new finding is an event; posture: counts over time"},
                "severity": dict(SETTABLE["severity"], default="moderate"),
                "category": {"type": "string", "description": "a group of rules (disabled_categories)"},
                "platforms": {"type": "array", "items": {"enum": ["ad", "entra"]}},
                "description": {"type": "string"},
                "requires": {"type": "object", "additionalProperties": False,
                             "description": "the rule is skipped, with the reason, when BloodHound lacks these",
                             "properties": {
                                 "kinds": {"type": "array", "items": {"type": "string"}},
                                 "edges": {"type": "array", "items": {"type": "string"}},
                                 "bloodhound": {"type": "string", "description": "a version, like >=8.9"}}},
                "cypher": {"type": "string", "minLength": 1, "format": "cypher",
                           "description": "read-only Cypher; {{max_items}} and the other built-ins: "
                                          + ", ".join(BUILTINS)},
                "items": {"enum": list(ITEMS), "default": "nodes",
                          "description": "nodes, edges (a path per finding) or counts (one row per domain)"},
                "group": {"enum": list(GROUPS), "description": "edges: one finding per holder, edge kind and domain"},
                "ignore_edges": {"type": "array", "items": {"type": "string"},
                                 "description": "edge kinds left out of the items (MemberOf by default)"},
                "exposure": {"type": "boolean", "description": "measure each holder's exposure (items: edges)"},
                "edge_label": {"type": "string", "maxLength": 30,
                               "description": "the attack shown on the item's edge in the report's graph, when the "
                                              "edge is only the right that opens it (ESC2: Enroll)"},
                "remediation": {"type": "string"},
                "edge_remediation": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 1000},
                                     "description": "items: edges: how to fix each edge kind, over the built-in "
                                                    "lines (remedies.py)"},
                "references": {"type": "array", "items": {"type": "string"}},
                "source": {"type": "object", "description": "where the rule comes from (library, guid, license)"},
                **{k: v for k, v in SETTABLE.items() if k != "severity"},
            }}
    output = {"type": "object", "additionalProperties": False, "required": ["type"], "properties": {
        "type": {"enum": sorted(OUTPUT_TYPES), "description": "file (NDJSON in /data), http (XSIAM, Splunk HEC), "
                                                              "webhook (Slack, Mattermost)"},
        "emit": {"enum": ["changes", "all"], "default": "changes",
                 "description": "changes: new findings only; all: every finding at every run"},
        "path": {"type": "string", "description": "file: the file name in /data"},
        "url": {"type": "string", "description": "the address (or url_env)"},
        "url_env": {"type": "string", "description": "the environment variable holding the URL"},
        "token_env": {"type": "string", "description": "the environment variable holding the token"},
        "header": {"type": "string", "description": "the header carrying the token (Authorization)"},
        "format": {"enum": ["ndjson", "hec"], "default": "ndjson",
                   "description": "ndjson (XSIAM, most collectors) or hec (Splunk)"},
        "template": {"type": "string", "description": "webhook: the text, with {severity} {rule_name} {text}..."},
        "insecure": {"type": "boolean", "description": "do not check the TLS certificate"},
        "gone": {"type": "boolean", "description": "also send item_gone events"}}}
    whole = {"type": "integer", "minimum": 1}
    glob = {"$schema": SCHEMA_URL, "title": "EyeHound settings (/config/eyehound.yaml)", "type": "object",
            "additionalProperties": False, "properties": {
                "poll_interval": dict(whole, default=DEFAULTS["poll_interval"],
                                      description="seconds between two checks for a new analysis"),
                "new_rules": {"enum": ["enabled", "disabled"], "default": "enabled",
                              "description": "rules added by an update: on at once, or off until you enable them"},
                "disabled_categories": {"type": "array", "items": {"type": "string"}, "default": [],
                                        "description": "whole categories off"},
                "rule_timeout": dict(whole, default=DEFAULTS["rule_timeout"], description="seconds one rule may run"),
                "max_items": dict(whole, default=DEFAULTS["max_items"], description="items one rule may return"),
                "stale_domain_days": {"type": "integer", "minimum": 0, "default": DEFAULTS["stale_domain_days"],
                                      "description": "days with no new data before a domain is reported as no "
                                                     "longer collected (0: off)"},
                "freshness_days": {"type": "integer", "minimum": 0, "default": DEFAULTS["freshness_days"],
                                   "description": "objects and edges not seen within these days before their "
                                                  "domain's last collection are left out (0: off)"},
                "exposure": {"type": "object", "additionalProperties": False,
                             "description": "the exposure of the attack path findings and the severity it gives",
                             "properties": {
                                 "enabled": {"type": "boolean", "default": EXPOSURE_DEFAULTS["enabled"]},
                                 "critical": {"type": "number", "minimum": 0, "maximum": 100,
                                              "default": EXPOSURE_DEFAULTS["critical"],
                                              "description": "% of the domain's accounts: critical from"},
                                 "high": {"type": "number", "minimum": 0, "maximum": 100,
                                          "default": EXPOSURE_DEFAULTS["high"], "description": "high from"},
                                 "moderate": {"type": "number", "minimum": 0, "maximum": 100,
                                              "default": EXPOSURE_DEFAULTS["moderate"], "description": "moderate from"},
                                 "minimum": {"enum": list(SEVERITIES), "default": EXPOSURE_DEFAULTS["minimum"],
                                             "description": "the severity below moderate"},
                                 "session_max_age": {"type": "integer", "minimum": 0,
                                                     "default": EXPOSURE_DEFAULTS["session_max_age"],
                                                     "description": "days; 0: every session counts"},
                                 "timeout": dict(whole, default=EXPOSURE_DEFAULTS["timeout"],
                                                 description="seconds of the walk"),
                                 "scope": {"enum": list(SCOPES), "default": EXPOSURE_DEFAULTS["scope"],
                                           "description": "the percentage of the accounts of the item's forest "
                                                          "(Microsoft's security boundary) or of its domain only"}}},
                "report": {"type": "object", "additionalProperties": False, "properties": {
                    "trends": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_TRENDS,
                               "default": REPORT_DEFAULTS["trends"],
                               "description": "the trend curves: exposure or rule ids"}}},
                "rules": {"type": "object", "description": "rule id -> the settings changed",
                          "additionalProperties": {"type": "object", "additionalProperties": False,
                                                   "properties": SETTABLE}},
                "outputs": {"type": "array", "items": output, "default": [],
                            "description": "where events go, on top of the ones set in eyehound.env"}}}
    return {"rule": rule, "global": glob}
