import base64
import csv
import hashlib
import io
import json
import os

from . import __version__
from .remedies import EDGE_REMEDIATION, remedy

# The report: one page, written at every run, served as is by the built-in server or opened from disk. Python gathers
# the run's data (rules, items, exposure, history, the graphs of the walk) into one JSON block; report.js draws the
# three views from it (Attack paths, Posture, Hygiene). Every name comes from the AD: the script writes them as text
# only, and the CSP lets no other script run (its hash).

SHOW = 500                  # items per rule in the page (the count says the rest)
TARGETS = 50                # targets per grouped item
HISTORY = 30                # runs per curve
UNKNOWN = "(unknown)"
EXPOSURE_KEY = "(exposure)"
TRENDS = ["exposure", "tier-zero-principals", "kerberoastable-users", "users-password-age", "users-inactive"]
HERE = os.path.dirname(os.path.abspath(__file__))


def asset(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


def env_of(item):
    return item.get("environment") or UNKNOWN


def environments(summary):
    # every domain / tenant with an item, the busiest first
    totals = {}
    for s in summary.values():
        for env, n in (s.get("by_environment") or {}).items():
            totals[env] = totals.get(env, 0) + n
    return sorted(totals, key=lambda e: (-totals[e], e))


def node(n):
    return {"id": n.get("objectid"), "name": n.get("name"), "kind": n.get("kind"), "t0": bool(n.get("tier_zero"))} \
        if n else None


def item_data(item, first_seen, new):
    out = {"key": item["key"], "text": item.get("text"), "env": env_of(item), "first_seen": (first_seen or "")[:10],
           "new": new, "severity": item.get("severity"), "why": item.get("severity_reason"),
           "named_domain": item.get("named_domain")}
    if item.get("object"):
        out["object"] = node(item["object"])
    if item.get("source"):
        out["source"], out["edge"] = node(item["source"]), item.get("edge")
        targets = item.get("targets") or ([item["target"]] if item.get("target") else [])
        out["targets"] = [node(t) for t in targets[:TARGETS]]
        out["target_count"] = item.get("target_count") or len(targets)
    if item.get("exposure"):
        out["exposure"] = item["exposure"]
    return out


def history(state, rid, envs):
    # {"*": all domains, env: one domain}: [[data_as_of, count], ...] oldest first
    out = {"*": [[(d or "")[:10], c] for d, c in state.history(rid, HISTORY)]}
    for env in envs:
        out[env] = [[(d or "")[:10], c] for d, c in state.history(rid, HISTORY, environment=env)]
    return out


def rule_data(rid, rule, s, state, changes, envs):
    out = {"id": rid, "name": rule.get("name") or rid, "kind": rule.get("kind", "alert"), "category": rule.get("category"),
           "severity": rule.get("severity"), "description": rule.get("description"),
           "remediation": rule.get("remediation"),
           "references": [r for r in rule.get("references") or [] if str(r).startswith("https://")],
           "by_exposure": bool(rule.get("exposure")), "counts": rule.get("items") == "counts",
           "edge_label": rule.get("edge_label"),
           "status": s.get("status"), "reason": s.get("reason"), "count": s.get("count"),
           "truncated": bool(s.get("truncated")), "by_env": s.get("by_environment") or {},
           "appeared": s.get("appeared") or 0, "gone": s.get("gone") or 0, "items": [], "gone_items": []}
    if s.get("status") not in ("ok", "baseline"):
        return out
    out["history"] = history(state, rid, envs)
    if out["counts"]:
        return out
    ch = changes.get(rid) or {}
    new = {i["key"] for i in ch.get("appeared") or []}
    stored = sorted(state.items(rid).values(), key=lambda v: str(v["item"].get("text")))
    out["items"] = [item_data(v["item"], v["first_seen"], v["item"]["key"] in new) for v in stored[:SHOW]]
    out["gone_items"] = [{"text": i.get("text"), "env": env_of(i)} for i in (ch.get("gone") or [])[:SHOW]]
    # how to fix each edge kind of the items shown (remedies.py, the rule's edge_remediation)
    out["edge_fix"] = {e: remedy(rule, e) for e in {i.get("edge") for i in out["items"]} if remedy(rule, e)}
    return out


LOW_LOCAL_GROUPS = 0.5     # under this share of computers with local group data, the report warns


def banners(config, failures, stale, quality=None):
    out = []
    if config.error:
        out.append({"level": "err", "title": "Config refused, the last good config was used",
                    "text": "\n".join(config.error)})
    out += [{"level": "err", "title": "Failed", "text": f} for f in failures]
    files = getattr(config, "rule_files", [])
    out += [{"level": "warn", "title": "A rule file has a problem" if w in files else "Config", "text": w}
            for w in config.warnings]
    for d, v in sorted((stale or {}).items(), key=lambda dv: -dv[1]["days"]):
        out.append({"level": "warn", "env": d, "title": f"{d}: no longer collected?",
                    "text": f"Its newest data is from {v['last_collected'][:10]}, {v['days']} days ago. Its findings "
                            "show the AD as it was then."})
    for d, q in sorted((quality or {}).items(), key=lambda dq: dq[1]["local_groups"]):
        if q["local_groups"] < LOW_LOCAL_GROUPS:
            pct = round(q["local_groups"] * 100)
            out.append({"level": "warn", "env": d, "title": f"{d}: local groups read on {pct} % of its computers",
                        "text": f"BloodHound only has local group data for {pct} % of this domain's computers, and "
                                f"sessions for {round(q['sessions'] * 100)} %. Most admin and RDP rights on computers are "
                                "missing, so the real exposure is higher than shown. The collector's account could not "
                                "read the other computers. SharpHound's --DumpComputerStatus tells whether access was "
                                "denied or the computers were unreachable."})
    return out


def data(run, summary, config, state, changes, failures, exposure=None, stale=None, paths=None, quality=None):
    rules = config.rules
    envs = environments(summary)
    exp = None
    if exposure:
        exp = {k: exposure.get(k) for k in ("by_environment", "error", "partial", "mode", "seconds",
                                            "session_max_age", "sessions_left_out", "top_fixes")}
        exp["history"] = history(state, EXPOSURE_KEY, sorted((exposure.get("by_environment") or {})))
        envs += [e for e in sorted(exp.get("by_environment") or {}) if e not in envs]
    trends = ((getattr(config, "settings", None) or {}).get("report") or {}).get("trends", TRENDS)
    return {"run": {"id": run["id"], "data_as_of": run.get("data_as_of"), "version": __version__},
            "envs": envs, "banners": banners(config, failures, stale, quality),
            "stale": {d: v["days"] for d, v in (stale or {}).items()}, "quality": quality or {},
            "rules": [rule_data(rid, rules[rid], s, state, changes, envs) for rid, s in sorted(summary.items())],
            "exposure": exp, "trends": [t for t in trends if t == "exposure" or t in summary],
            "paths": paths or {"holders": {}, "nodes": {}}, "edge_fix": edge_fixes(paths)}


def edge_fixes(paths):
    # how to fix each edge kind drawn upstream of a holder or after a target (the item's own edge is the rule's)
    kinds = {kind for h in ((paths or {}).get("holders") or {}).values() for _, _, kind in h.get("edges") or []}
    kinds |= {kind for nexts in ((paths or {}).get("after") or {}).values() for _, kind in nexts}
    return {k: EDGE_REMEDIATION[k] for k in sorted(kinds) if k in EDGE_REMEDIATION}


def page(payload):
    # the data as JSON that no "<" can close early, the script allowed by its hash only
    # dagre lays the graphs out (vendor/, MIT, its license kept in the page)
    notice = "/* dagre 3.1.4 (https://github.com/dagrejs/dagre), " + " ".join(asset("vendor/dagre-LICENSE").split()) + " */"
    script = notice + "\n" + asset("vendor/dagre-3.1.4.min.js") + "\n" + asset("report.js")
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    blob = json.dumps(payload, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e") \
        .replace("&", "\\u0026")
    csp = f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-{digest}'"
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{csp}\">"
            f"<title>EyeHound report, run {payload['run']['id']}</title><style>{asset('report.css')}</style></head>"
            f"<body><noscript>The report needs JavaScript (only its own script runs).</noscript>"
            f"<script type='application/json' id='eyehound-data'>{blob}</script>"
            f"<script>{script}</script></body></html>")


def embedded(page):
    # the data of a written page (tests, tools)
    start = page.index("id='eyehound-data'>") + len("id='eyehound-data'>")
    return json.loads(page[start:page.index("</script>", start)])


CSV_COLUMNS = ["rule_id", "rule_name", "rule_kind", "category", "severity", "environment", "first_seen", "text",
               "principal", "principal_objectid", "principal_kind", "edge", "targets", "target_count",
               "exposure_percent", "exposed_accounts", "of_accounts", "remediation", "key"]


def cell(value):
    # an AD name is anyone's choice: a cell a spreadsheet would read as a formula starts with a quote
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return "" if value is None else value


def findings_csv(summary, config, state):
    # every finding of the rules that ran (not only the 500 per rule of the page), one row each, for a spreadsheet
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for rid, s in sorted(summary.items()):
        rule = config.rules.get(rid) or {}
        if s.get("status") not in ("ok", "baseline") or rule.get("items") == "counts":
            continue
        for v in sorted(state.items(rid).values(), key=lambda v: str(v["item"].get("text"))):
            item = v["item"]
            who = item.get("source") or item.get("object") or {}
            targets = item.get("targets") or ([item["target"]] if item.get("target") else [])
            e = item.get("exposure") or {}
            w.writerow([cell(x) for x in (
                rid, rule.get("name") or rid, rule.get("kind", "alert"), rule.get("category"),
                item.get("severity") or rule.get("severity"), item.get("environment"), (v.get("first_seen") or "")[:10],
                item.get("text"), who.get("name"), who.get("objectid"), who.get("kind"), item.get("edge"),
                "; ".join(str(t.get("name") or t.get("objectid")) for t in targets[:100]),
                item.get("target_count", len(targets)) if item.get("edge") else None,
                e.get("percent"), e.get("principals"), e.get("of"),
                remedy(rule, item.get("edge")) or rule.get("remediation"), item.get("key"))])
    return "\ufeff" + out.getvalue()        # the BOM: Excel reads the file as UTF-8


def build(run, summary, config, state, changes, failures, exposure=None, stale=None, paths=None, quality=None):
    # {relative path: content}: one page (the domain is picked in it) and every finding as CSV
    return {"report.html": page(data(run, summary, config, state, changes, failures, exposure, stale, paths, quality)),
            "findings.csv": findings_csv(summary, config, state)}


def write_all(data_dir, pages):
    for rel, html_page in pages.items():
        write(os.path.join(data_dir, rel), html_page)


def write(path, page):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(page)
    os.replace(tmp, path)
