import hashlib
import json
import re

from eyehound import quote, EDGE_KIND_RE

KINDS = ("alert", "posture")
SEVERITIES = ("info", "low", "moderate", "high", "critical")
# counts: posture rules returning one row per domain (RETURN ... AS environment, count(...) AS count), no items
ITEMS = ("nodes", "edges", "counts")
# edge rules: one item per edge (default) or per holder, edge kind and environment
GROUPS = ("holder",)
RULE_KEYS = {"id", "name", "kind", "severity", "category", "platforms", "description", "requires", "cypher", "items",
             "ignore_edges", "group", "params", "exclude", "realert_after", "enabled", "remediation", "references",
             "source", "max_items", "exposure", "edge_label", "edge_remediation"}
REQUIRES_KEYS = {"kinds", "edges", "bloodhound"}
OVERRIDE_KEYS = {"enabled", "severity", "params", "exclude", "realert_after", "max_items"}
EXCLUDE_KEYS = {"objectid", "key", "reason", "until"}
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}")
DURATION_RE = re.compile(r"^(\d+)([dh])$")
VERSION_RE = re.compile(r"^(>=|<=|>|<|==)?\s*(\d+(\.\d+)*)$")
# filled by the scanner at run time, a rule's params cannot use these names. control_edges: the traversable edges
# minus those that only nest groups, for "does this group hold a right" tests that must not follow MemberOf
# fresh_session: a condition on the computer s and its HasSession edge r, true for a session seen in the
# exposure.session_max_age days before the newest session of s's domain ("true" when every session counts)
BUILTINS = ("traversable_edges", "control_edges", "max_items", "fresh_session", "fresh_node")
NESTING_EDGES = ("MemberOf", "ClaimSpecialIdentity")
# Cypher that changes the graph: refused whatever the rule's origin
WRITE_RE = re.compile(r"\b(CREATE|MERGE|SET|DELETE|DETACH|REMOVE|FOREACH|CALL|LOAD\s+CSV)\b", re.I)


class RuleError(ValueError):
    pass


def duration(value):
    # "30d" / "12h" -> seconds
    m = DURATION_RE.match(str(value or ""))
    if not m:
        raise RuleError(f"realert_after: {value!r} is not a duration like 30d or 12h")
    return int(m.group(1)) * (86400 if m.group(2) == "d" else 3600)


def strip_cypher(cypher):
    # without strings and comments, so a word inside a description or a name is not read as a keyword
    text = re.sub(r"'(\\.|[^'\\])*'|\"(\\.|[^\"\\])*\"", "''", cypher)
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def check_rule(rule, where):
    problems = []
    for key in rule:
        if key not in RULE_KEYS:
            problems.append(f"{where}: unknown key {key!r}{suggest(key, RULE_KEYS)}")
    for key in ("id", "name", "cypher"):
        if not isinstance(rule.get(key), str) or not rule.get(key).strip():
            problems.append(f"{where}: {key} is required (text)")
    if isinstance(rule.get("id"), str) and not ID_RE.match(rule["id"]):
        problems.append(f"{where}: id {rule['id']!r} must be lowercase letters, digits and dashes")
    if rule.get("kind", "alert") not in KINDS:
        problems.append(f"{where}: kind must be one of {', '.join(KINDS)}")
    if rule.get("severity", "moderate") not in SEVERITIES:
        problems.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
    if rule.get("items", "nodes") not in ITEMS:
        problems.append(f"{where}: items must be one of {', '.join(ITEMS)}")
    if rule.get("group") is not None:
        if rule["group"] not in GROUPS:
            problems.append(f"{where}: group must be one of {', '.join(GROUPS)}")
        elif rule.get("items", "nodes") != "edges":
            problems.append(f"{where}: group needs items: edges")
    if rule.get("edge_label") is not None and (not isinstance(rule["edge_label"], str)
                                               or not re.match(r"^[\w .·-]{1,30}$", rule["edge_label"])):
        problems.append(f"{where}: edge_label must be a short name (letters, digits, spaces, at most 30)")
    fixes = rule.get("edge_remediation")
    if fixes is not None and (not isinstance(fixes, dict) or not all(
            isinstance(k, str) and EDGE_KIND_RE.match(k) and isinstance(v, str) and 0 < len(v) <= 1000
            for k, v in fixes.items())):
        problems.append(f"{where}: edge_remediation must map edge kinds to a text (at most 1,000 characters)")
    if rule.get("items") == "counts":
        if rule.get("kind", "alert") != "posture":
            problems.append(f"{where}: items: counts needs kind: posture (counts have no items to alert on)")
        if isinstance(rule.get("cypher"), str) and not re.search(r"\bAS\s+environment\b.*\bAS\s+count\b",
                                                                 rule["cypher"], re.S):
            problems.append(f"{where}: items: counts needs RETURN <domain> AS environment, count(...) AS count")
        if rule.get("exclude"):
            problems.append(f"{where}: exclude does not apply to items: counts (no objects to exclude)")
    if not isinstance(rule.get("enabled", True), bool):
        problems.append(f"{where}: enabled must be true or false")
    if rule.get("exposure") is not None:
        if not isinstance(rule["exposure"], bool):
            problems.append(f"{where}: exposure must be true or false")
        elif rule["exposure"] and rule.get("items", "nodes") != "edges":
            problems.append(f"{where}: exposure needs items: edges (the exposure is measured from each edge's holder)")
    if rule.get("max_items") is not None and not whole(rule["max_items"]):
        problems.append(f"{where}: max_items must be a whole number above 0")
    requires = rule.get("requires") or {}
    if not isinstance(requires, dict):
        problems.append(f"{where}: requires must be a mapping")
        requires = {}
    for key in requires:
        if key not in REQUIRES_KEYS:
            problems.append(f"{where}: requires: unknown key {key!r}{suggest(key, REQUIRES_KEYS)}")
    for key in ("kinds", "edges"):
        if not isinstance(requires.get(key) or [], list):
            problems.append(f"{where}: requires.{key} must be a list of names")
            continue
        for name in requires.get(key) or []:
            if not isinstance(name, str) or not EDGE_KIND_RE.match(name):
                problems.append(f"{where}: requires.{key}: {name!r} is not a kind name")
    if requires.get("bloodhound") is not None and not VERSION_RE.match(str(requires["bloodhound"])):
        problems.append(f"{where}: requires.bloodhound must look like >=8.9")
    params = rule.get("params") or {}
    if not isinstance(params, dict):
        problems.append(f"{where}: params must be a mapping")
        params = {}
    for name, value in params.items():
        if name in BUILTINS:
            problems.append(f"{where}: params.{name} is a built-in name")
        if not param_ok(value):
            problems.append(f"{where}: params.{name} must be a number, a text or a list of texts")
    if isinstance(rule.get("cypher"), str):
        if WRITE_RE.search(strip_cypher(rule["cypher"])):
            problems.append(f"{where}: the cypher writes to the graph (CREATE, MERGE, SET, DELETE...): refused")
        for name in PLACEHOLDER_RE.findall(rule["cypher"]):
            if name not in params and name not in BUILTINS:
                problems.append(f"{where}: cypher uses {{{{{name}}}}} but params has no {name}")
    # the texts may show a param's value too ("no logon for {{days}} days"), never a built-in
    for key in ("name", "description", "remediation"):
        if isinstance(rule.get(key), str):
            for name in PLACEHOLDER_RE.findall(rule[key]):
                if name not in params:
                    problems.append(f"{where}: {key} uses {{{{{name}}}}} but params has no {name}")
    if rule.get("realert_after") is not None:
        try:
            duration(rule["realert_after"])
        except RuleError as e:
            problems.append(f"{where}: {e}")
    problems += check_excludes(rule.get("exclude"), where)
    return problems


def check_override(rule_id, override, where):
    problems = []
    if not isinstance(override, dict):
        return [f"{where}: {rule_id}: must be a mapping"]
    for key in override:
        if key not in OVERRIDE_KEYS:
            problems.append(f"{where}: {rule_id}: unknown key {key!r}{suggest(key, OVERRIDE_KEYS)}")
    if override.get("max_items") is not None and not whole(override["max_items"]):
        problems.append(f"{where}: {rule_id}: max_items must be a whole number above 0")
    if "enabled" in override and not isinstance(override["enabled"], bool):
        problems.append(f"{where}: {rule_id}: enabled must be true or false")
    if override.get("severity") is not None and override["severity"] not in SEVERITIES:
        problems.append(f"{where}: {rule_id}: severity must be one of {', '.join(SEVERITIES)}")
    if override.get("realert_after") is not None:
        try:
            duration(override["realert_after"])
        except RuleError as e:
            problems.append(f"{where}: {rule_id}: {e}")
    for name, value in (override.get("params") or {}).items():
        if not param_ok(value):
            problems.append(f"{where}: {rule_id}: params.{name} must be a number, a text or a list of texts")
    problems += check_excludes(override.get("exclude"), f"{where}: {rule_id}")
    return problems


def check_excludes(excludes, where):
    problems = []
    if excludes is None:
        return problems
    if not isinstance(excludes, list):
        return [f"{where}: exclude must be a list"]
    for i, ex in enumerate(excludes):
        if not isinstance(ex, dict) or not (ex.get("objectid") or ex.get("key")):
            problems.append(f"{where}: exclude[{i}] needs an objectid or a key")
            continue
        for key in ex:
            if key not in EXCLUDE_KEYS:
                problems.append(f"{where}: exclude[{i}]: unknown key {key!r}{suggest(key, EXCLUDE_KEYS)}")
        if not ex.get("reason"):
            problems.append(f"{where}: exclude[{i}]: a reason is required")
        if ex.get("until") is not None and not re.match(r"^\d{4}-\d\d-\d\d$", str(ex["until"])):
            problems.append(f"{where}: exclude[{i}]: until must be a date like 2027-06-30")
    return problems


def whole(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def param_ok(value):
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float, str)):
        return True
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def suggest(word, known):
    import difflib
    close = difflib.get_close_matches(word, known, n=1)
    return f", did you mean {close[0]!r}?" if close else ""


def merge(rule, override):
    # a default rule with the user's override applied; params merge key by key, exclusions add up
    out = dict(rule)
    for key in ("enabled", "severity", "realert_after", "max_items"):
        if key in override:
            out[key] = override[key]
    if override.get("params"):
        out["params"] = {**(rule.get("params") or {}), **override["params"]}
    if override.get("exclude"):
        out["exclude"] = (rule.get("exclude") or []) + override["exclude"]
    return out


def cypher_hash(rule):
    # what decides the items and their keys: a new value rebuilds the rule's baseline instead of sending what a
    # config change found as if the AD had changed
    text = rule["cypher"] + (f"\ngroup: {rule['group']}" if rule.get("group") else "")
    if rule.get("items", "nodes") != "nodes":
        text += f"\nitems: {rule['items']}"
    if rule.get("params"):
        text += "\nparams: " + json.dumps(rule["params"], sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def fill(text, params):
    # a rule's text with {{name}} replaced by the param's value, as the user set it (lists joined with commas)
    if not isinstance(text, str):
        return text

    def value(m):
        v = params.get(m.group(1))
        if v is None:
            return m.group(0)
        return ", ".join(str(x) for x in v) if isinstance(v, list) else str(v)
    return PLACEHOLDER_RE.sub(value, text)


def render(rule, builtins):
    # the rule's cypher with {{name}} replaced: params first, then the scanner's built-ins
    values = {**builtins, **(rule.get("params") or {})}

    def value(m):
        v = values[m.group(1)]
        if m.group(1) in ("traversable_edges", "control_edges"):
            return "|".join(v)
        if m.group(1) in ("fresh_session", "fresh_node"):
            return v                    # a Cypher condition built by the scanner, not a value
        if isinstance(v, list):
            return "[" + ", ".join(quote(x) for x in v) + "]"
        if isinstance(v, str):
            return quote(v)
        return str(v)
    return PLACEHOLDER_RE.sub(value, rule["cypher"])


def edge_builtins(client, cypher, builtins):
    # fills the edge lists a rule uses, once per run
    if ("traversable_edges" in cypher or "control_edges" in cypher) and "traversable_edges" not in builtins:
        edges = client.traversable_edges()
        builtins["traversable_edges"] = edges
        builtins["control_edges"] = [e for e in edges if e not in NESTING_EDGES]


def version_ok(spec, version):
    if not spec:
        return True
    if not version:
        return False
    op, wanted = VERSION_RE.match(str(spec)).group(1) or ">=", VERSION_RE.match(str(spec)).group(2)
    have = tuple(int(x) for x in re.findall(r"\d+", version)[:3])
    want = tuple(int(x) for x in wanted.split("."))
    have = have[:len(want)] + (0,) * (len(want) - len(have[:len(want)]))
    return {">=": have >= want, "<=": have <= want, ">": have > want, "<": have < want, "==": have == want}[op]


def node(n):
    props = n.get("properties") or {}
    return {"name": n.get("label") or props.get("name"), "objectid": n.get("objectId") or props.get("objectid"),
            "kind": n.get("kind"), "tier_zero": n.get("isTierZero")}


def environment(n):
    # the domain or tenant; rules run without properties (lighter answers), so mostly from the name:
    # NAME@DOMAIN for users / groups / Entra objects, HOST.DOMAIN for computers
    props = n.get("properties") or {}
    if props.get("domain") or props.get("tenantid"):
        return props.get("domain") or props.get("tenantid")
    name = n.get("label") or ""
    if n.get("kind") == "Domain":
        return name or None
    if "@" in name:
        return name.rsplit("@", 1)[1] or None
    if n.get("kind") == "Computer" and "." in name:
        return name.split(".", 1)[1]
    return None


def items(rule, graph):
    # a node rule: one item per node; an edge rule: one item per edge (ignore_edges, MemberOf by default, left out)
    nodes = graph.get("nodes") or {}
    out = {}
    if rule.get("items", "nodes") == "nodes":
        for n in nodes.values():
            obj = node(n)
            if obj["objectid"]:
                out[obj["objectid"]] = {"key": obj["objectid"], "environment": environment(n), "object": obj,
                                        "text": obj["name"] or obj["objectid"]}
        return out
    ignore = set(rule.get("ignore_edges", ["MemberOf"]))
    for e in graph.get("edges") or []:
        kind = e.get("kind") or e.get("label")
        src, dst = nodes.get(str(e.get("source"))), nodes.get(str(e.get("target")))
        if kind in ignore or not src or not dst:
            continue
        s, t = node(src), node(dst)
        key = f"{s['objectid']}|{kind}|{t['objectid']}"
        out[key] = {"key": key, "environment": environment(dst) or environment(src), "source": s, "edge": kind,
                    "target": t, "text": f"{s['name']} -[{kind}]-> {t['name']}"}
    return out


def counts(literals):
    # the rows of a counts rule: BloodHound sends each row as key / value pairs one after the other
    out, env = {}, None
    for cell in literals or []:
        if cell.get("key") == "environment":
            env = cell.get("value")
        elif cell.get("key") == "count":
            out[env] = out.get(env, 0) + int(cell.get("value") or 0)
    return out


def group(found):
    # edge items of one holder, one edge kind and one environment together: 96 AddSecret edges of one service
    # principal are one finding with 96 targets. Exclusions and environments are applied to the edges first
    out = {}
    for item in sorted(found.values(), key=lambda i: i["key"]):
        s, kind, env = item["source"], item["edge"], item.get("environment")
        key = f"{s['objectid']}|{kind}|{env or ''}"
        g = out.setdefault(key, {"key": key, "environment": env, "source": s, "edge": kind, "targets": []})
        if item.get("named_domain"):
            g["named_domain"] = item["named_domain"]
        g["targets"].append(item["target"])
    for g in out.values():
        g["targets"].sort(key=lambda t: (not t.get("tier_zero"), t.get("name") or t.get("objectid") or ""))
        g["target_count"] = len(g["targets"])
        names = [t.get("name") or t.get("objectid") for t in g["targets"]]
        what = names[0] if len(names) == 1 else (f"{len(names)} objects: " + ", ".join(names[:5])
                                                 + (", ..." if len(names) > 5 else ""))
        g["text"] = f"{g['source']['name'] or g['source']['objectid']} -[{g['edge']}]-> {what}"
    return out


def excluded(item, excludes, today):
    # an exclusion matches the item's key, or the objectid of its object / source / target; expired ones are ignored
    ids = {item["key"]} | {item[k]["objectid"] for k in ("object", "source", "target") if item.get(k)}
    for ex in excludes or []:
        if ex.get("until") and str(ex["until"]) < today:
            continue
        if ex.get("key") in ids or ex.get("objectid") in ids:
            return ex
    return None
