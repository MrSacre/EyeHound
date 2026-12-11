import base64
import os
import re
import urllib.parse

from eyehound import quote

from .remedies import remedy

SEVERITIES = ("critical", "high", "moderate", "low", "info")
COLORS = {"critical": "1;35", "high": "1;31", "moderate": "1;33", "low": "1;32", "info": "1;34",
          "rule": "36", "dim": "2", "new": "1;31", "gone": "1;32", "realert": "1;33", "escalated": "1;35"}
TAGS = {"item_appeared": "new", "item_gone": "gone", "item_realert": "realert", "item_escalated": "escalated"}


def use_color(stream, wanted=True):
    return wanted and not os.environ.get("NO_COLOR") and hasattr(stream, "isatty") and stream.isatty()


def paint(text, what, color):
    return f"\033[{COLORS[what]}m{text}\033[0m" if color and what in COLORS else text


def severity_of(rule, item):
    return item.get("severity") or rule.get("severity") or "moderate"


def finding_line(rule, item, color=False):
    sev = severity_of(rule, item)
    line = f"[{paint(sev, sev, color)}] [{paint(rule['id'], 'rule', color)}] {item.get('text')}"
    exposure = item.get("exposure") or {}
    if exposure.get("percent") is not None:
        line += paint(f"  exposure {exposure['percent']:.1f} %", "dim", color)
    return line


def details(rule, item, bh_url=None, color=False):
    # the lines under a finding with -v: what the rule is, why this severity, how to fix it, where to see it
    out = [("rule", rule.get("name"))]
    if item.get("severity_reason"):
        out.append(("why", item["severity_reason"]))
    out.append(("fix", remedy(rule, item.get("edge")) or rule.get("remediation")))
    link = explore_url(bh_url, item)
    if link:
        out.append(("open", link))
    return [paint(f"    {k}: ", "dim", color) + str(v) for k, v in out if v]


def item_cypher(item):
    # a query that shows the finding in BloodHound's Explore page
    if item.get("edge") and (item.get("source") or {}).get("objectid"):
        if not re.fullmatch(r"[A-Za-z0-9_]+", item["edge"]):
            return None
        targets = [t.get("objectid") for t in (item.get("targets") or [item.get("target") or {}]) if t.get("objectid")]
        if not targets:
            return None
        return (f"MATCH p=(s)-[:{item['edge']}]->(t) WHERE s.objectid = {quote(item['source']['objectid'])} "
                f"AND t.objectid IN [{', '.join(quote(t) for t in targets[:20])}] RETURN p")
    obj = item.get("object") or {}
    if obj.get("objectid"):
        return f"MATCH (n) WHERE n.objectid = {quote(obj['objectid'])} RETURN n"
    return None


def explore_url(bh_url, item):
    # BloodHound's UI reads the Cypher of its Explore page from the URL, in base64
    query = item_cypher(item) if bh_url else None
    if not query:
        return None
    encoded = urllib.parse.quote(base64.b64encode(query.encode()).decode(), safe="")
    return f"{bh_url.rstrip('/')}/ui/explore?searchType=cypher&exploreSearchTab=cypher&cypherSearch={encoded}"


def count_line(rule, by_environment, color=False):
    counts = " | ".join(f"{env} {n:,}" for env, n in sorted(by_environment.items())) or "0"
    return f"[{paint('count', 'dim', color)}] [{paint(rule['id'], 'rule', color)}] {counts}"


def change_line(event):
    # one line per change in the logs of watch: [new] [critical] [rule-id] text
    tag = TAGS.get(event["event"])
    if not tag:
        return None
    rule = event.get("rule") or {}
    line = f"[{tag}] [{event.get('severity')}] [{rule.get('id')}] {event.get('text')}"
    exposure = event.get("exposure") or {}
    if exposure.get("percent") is not None:
        line += f"  exposure {exposure['percent']:.1f} %"
    if event["event"] == "item_escalated":
        line += f"  (was {event.get('previous_severity')})"
    return line


def rank(severity):
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)
