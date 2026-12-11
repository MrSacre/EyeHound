import os
import sys
import tempfile

# The report page drawn in a real Chromium: the three views, the domain filter, the attack path graph, and an AD name
# made of HTML that must stay text. Needs Playwright and a Chromium; skipped without them
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "scanner")]
from eyehound_scanner import report  # noqa: E402
from eyehound_scanner.rules import check_rule  # noqa: E402
from eyehound_scanner.remedies import EDGE_REMEDIATION  # noqa: E402

# the edge labels and objects of the graph whose boxes overlap (none expected)
OVERLAPS = """() => {
  const svg = document.querySelector('.canvas svg');
  const box = el => { const b = el.getBBox(), m = svg.getCTM().inverse().multiply(el.getCTM());
    return [b.x + m.e, b.y + m.f, b.x + m.e + b.width, b.y + m.f + b.height]; };
  const tags = [...svg.querySelectorAll('g.tag')].map(box), nodes = [...svg.querySelectorAll('g.node')].map(box);
  const hit = (a, b) => a[0] < b[2] - 1 && b[0] < a[2] - 1 && a[1] < b[3] - 1 && b[1] < a[3] - 1;
  const out = [];
  tags.forEach((a, i) => tags.slice(i + 1).forEach(b => hit(a, b) && out.push('tag/tag')));
  tags.forEach(a => nodes.forEach(b => hit(a, b) && out.push('tag/node')));
  return out; }"""

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    print("test_report: skipped (no Playwright)")
    sys.exit(0)

EVIL = "<img src=x onerror=window.pwned=1>@CORP.LOCAL"


def node(oid, name, kind, t0=False):
    return {"id": oid, "name": name, "kind": kind, "t0": t0}


def item(key, text, env, sev, source=None, edge=None, targets=None, exposure=None, new=False):
    out = {"key": key, "text": text, "env": env, "first_seen": "2026-12-01", "new": new, "severity": sev, "why": None,
           "named_domain": None}
    if source:
        out.update(source=source, edge=edge, targets=targets, target_count=len(targets))
    if exposure:
        out["exposure"] = exposure
    return out


def rule(rid, name, kind="alert", severity="critical", items=(), by_env=None, counts=False):
    hist = {"*": [["2026-12-01", 3], ["2026-12-02", 4]], "CORP.LOCAL": [["2026-12-01", 2], ["2026-12-02", 3]],
            "EMEA.LOCAL": [["2026-12-01", 1], ["2026-12-02", 1]]}
    return {"id": rid, "name": name, "kind": kind, "category": "Tier Zero", "severity": severity, "description": "d",
            "remediation": "fix it", "references": ["https://example.org/x"], "by_exposure": True, "counts": counts,
            "status": "ok", "reason": None, "count": sum((by_env or {}).values()), "truncated": False,
            "by_env": by_env or {}, "appeared": 1, "gone": 0, "items": list(items), "gone_items": [], "history": hist,
            "edge_fix": {"GenericAll": "Remove the ACE <b>now</b>"}}


helpdesk, adm, dc = node("G1", "HELPDESK@CORP.LOCAL", "Group"), node("U9", "ADM@CORP.LOCAL", "User", True), \
    node("C1", "DC01.CORP.LOCAL", "Computer", True)
payload = {
    "run": {"id": 4, "data_as_of": "2026-12-02T08:00:00Z", "version": "test"},
    "envs": ["CORP.LOCAL", "EMEA.LOCAL"], "stale": {"EMEA.LOCAL": 80},
    "quality": {"CORP.LOCAL": {"local_groups": 0.0656, "sessions": 0.198, "computers": 100, "as_of": "2026-12-02T08:00:00Z"}},
    "banners": [{"level": "warn", "env": "EMEA.LOCAL", "title": "EMEA.LOCAL: no longer collected?", "text": "old"}],
    "rules": [
        rule("r-choke", "Choke points", items=[
            item("G1|GenericAll|U9", "HELPDESK -[GenericAll]-> 2 objects", "CORP.LOCAL", "high", helpdesk, "GenericAll",
                 [adm, dc], {"principals": 4, "of": 10, "percent": 40.0, "direct_controllers": 2,
                  "forest": ["CORP.LOCAL", "KIDS.CORP.LOCAL"]}, new=True),
            item("E1|AdminTo|C2", "E1 -[AdminTo]-> EDC", "EMEA.LOCAL", "low", node("E1", EVIL, "User"), "AdminTo",
                 [node("C2", "EDC.EMEA.LOCAL", "Computer", True)], {"principals": 1, "of": 25, "percent": 4.0})],
             by_env={"CORP.LOCAL": 1, "EMEA.LOCAL": 1}),
        dict(rule("r-esc2", "ESC2 templates", items=[
            item("G3|Enroll|T1", "AUTH USERS -[Enroll]-> TPL", "CORP.LOCAL", "critical", node("G3", "AUTH USERS@CORP.LOCAL", "Group"),
                 "Enroll", [node("T1", "TPL@CORP.LOCAL", "CertTemplate", True)],
                 {"principals": 10, "of": 10, "percent": 100.0, "direct_controllers": 0})], by_env={"CORP.LOCAL": 1}),
             edge_label="ESC2"),
        rule("r-kerb", "Kerberoastable", kind="posture", severity="moderate", by_env={"CORP.LOCAL": 1},
             items=[item("U5", "SVC@CORP.LOCAL", "CORP.LOCAL", None)]),
        rule("r-count", "Old passwords", kind="posture", severity="low", counts=True, by_env={"CORP.LOCAL": 120}),
    ],
    "exposure": {"by_environment": {"CORP.LOCAL": {"principals": 4, "of": 10, "percent": 40.0},
                                    "EMEA.LOCAL": {"principals": 1, "of": 25, "percent": 4.0}},
                 "error": None, "partial": False, "mode": "holders", "seconds": 1, "session_max_age": 7,
                 "sessions_left_out": 0, "history": {"*": [["2026-12-01", 4], ["2026-12-02", 5]],
                                                     "CORP.LOCAL": [["2026-12-01", 3], ["2026-12-02", 4]]},
                 "top_fixes": {"objects": [{"objectid": "G1", "name": "HELPDESK@CORP.LOCAL", "environment": "CORP.LOCAL",
                                            "principals": 4, "percent": 80.0, "cumulative": 80.0,
                                            "rights": {"GenericAll": 2}}]}},
    "trends": ["exposure", "r-count"],
    "paths": {"holders": {"G1": {"edges": [["U1", "G1", "MemberOf"], ["G2", "G1", "MemberOf"], ["U2", "G2", "MemberOf"]],
                                 "more": {"G1": 40}}},
              "after": {"T1": [["CA1", "PublishedTo"]], "CA1": [["NT1", "TrustedForNTAuth"]],
                        "NT1": [["DOM", "NTAuthStoreFor"]]},
              "nodes": {"CA1": {"name": "CORP-CA@CORP.LOCAL", "kind": "EnterpriseCA"},
                        "NT1": {"name": "NTAUTH@CORP.LOCAL", "kind": "NTAuthStore"},
                        "DOM": {"name": "CORP.LOCAL", "kind": "Domain", "tier_zero": True}, "U1": {"name": "ALICE@CORP.LOCAL", "kind": "User"}, "G2": {"name": "IT@CORP.LOCAL", "kind": "Group"},
                        "U2": {"name": "BOB@CORP.LOCAL", "kind": "User"}}},
    "edge_fix": {"MemberOf": "Take <i>out</i> of the group"},
}
# the page gets how to fix every edge kind drawn around the holders and after the targets
fixes = report.edge_fixes(payload["paths"])
assert fixes["MemberOf"] == EDGE_REMEDIATION["MemberOf"] and "GenericAll" not in fixes, fixes
path = os.path.join(tempfile.mkdtemp(prefix="eh-report-"), "report.html")
report.write(path, report.page(payload))
assert report.embedded(open(path).read()) == payload

with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.goto("file://" + path)
    # attack paths: the worst type first, its findings, the graph of the first one (upstream, holder, targets)
    assert page.locator(".type").count() == 2 and "ESC2 templates" in page.locator(".type").first.inner_text()
    # a right that opens an attack: named after it, with the chain behind the template up to the domain
    esc2 = page.locator(".canvas svg").text_content()
    for name in ("ESC2 (Enroll)", "TPL", "CORP-CA", "PublishedTo", "NTAUTH", "NTAuthStoreFor", "CORP.LOCAL"):
        assert name in esc2, name
    page.locator(".type", has_text="Choke points").click()
    assert page.locator(".rows .row").count() == 2
    assert page.locator(".rows .row td.t").first.inner_text().startswith("HELPDESK")  # high before low
    assert page.locator(".rows .row td.t .dom").first.inner_text() == "@CORP.LOCAL"   # the domain apart, in grey
    assert page.locator(".rows .row").nth(1).locator("td").nth(2).inner_text() == "AdminTo on EDC"  # target without domain
    graph = page.locator(".canvas svg").text_content()
    for name in ("ALICE", "IT", "BOB", "HELPDESK", "ADM", "DC01", "+40 more", "GenericAll", "MemberOf"):
        assert name in graph, name
    panel = page.locator(".panel").text_content()             # the finding, its edge's own remediation as text
    assert "How to fix this GenericAll" in panel and "Remove the ACE <b>now</b>" in panel, panel
    assert "40.0 % of the forest of CORP.LOCAL" in panel and "CORP.LOCAL, KIDS.CORP.LOCAL" in panel, panel
    # no label over another label or over an object
    clash = page.evaluate(OVERLAPS)
    assert not clash, clash
    # hovering an edge: it and the rest of its path in red (MemberOf from BOB: then IT -> HELPDESK -> targets)
    assert page.locator(".canvas svg path.hl").count() == 0
    page.locator(".canvas svg path.hit").first.dispatch_event("mouseenter")
    lit = page.locator(".canvas svg path.hl").count()
    assert lit >= 3 and page.locator(".canvas svg text.hl").count() >= 1, lit
    page.locator(".canvas svg path.hit").first.dispatch_event("mouseleave")
    assert page.locator(".canvas svg path.hl").count() == 0
    # a click on an edge: the panel tells how to fix that edge, the edge stays red; back to the finding
    page.locator(".canvas svg g.tag", has_text="MemberOf").first.click()
    panel = page.locator(".panel").text_content()
    assert "Edge" in panel and "Take <i>out</i> of the group" in panel and page.locator(".panel i").count() == 0, panel
    assert page.locator(".canvas svg path.hl").count() >= 1
    page.locator(".panel button.link").click()
    assert "How to fix this GenericAll" in page.locator(".panel").text_content()
    assert page.locator(".canvas svg path.hl").count() == 0
    # a click on an object: what it is
    page.locator(".canvas svg g.node", has_text="ALICE").click()
    assert "Object" in page.locator(".panel").text_content() and "User" in page.locator(".panel").text_content()
    # full screen: the lists hidden, Esc brings them back
    page.locator(".gbar .gbtn").click()
    assert page.locator(".paths.focus").count() == 1 and not page.locator(".side").is_visible() \
        and not page.locator(".flist").is_visible()
    page.keyboard.press("Escape")
    assert page.locator(".paths.focus").count() == 0 and page.locator(".side").is_visible()
    # the AD name made of HTML: shown as text, never run. A click keeps the list (and where it is scrolled)
    page.evaluate("document.querySelector('.rows').dataset.mark = 'same'")
    page.locator(".rows .row").nth(1).click()
    assert page.evaluate("document.querySelector('.rows').dataset.mark") == "same"
    assert page.locator(".rows .row.on").count() == 1 and page.locator(".rows .row").nth(1).get_attribute("class").endswith("on")
    assert "<img src=x" in page.locator(".gcard").text_content() and page.locator("main img").count() == 0
    assert page.evaluate("window.pwned") is None
    # the domain filter: EMEA only
    page.select_option("select.env", "EMEA.LOCAL")
    assert page.locator(".type").count() == 1 and page.locator(".rows .row").count() == 1 and "EMEA.LOCAL: no longer collected?" in page.inner_text("main")
    # posture: exposure of the domain, top fixes of the domain (none there), the domains table
    page.get_by_role("button", name="Posture").click()
    text = page.inner_text("main")
    assert "4.0 %" in text and "1 of 25 accounts" in text and "No data for this domain." in text, text
    page.select_option("select.env", "*")
    text = page.inner_text("main")
    assert "14.3 %" in text and "HELPDESK@CORP.LOCAL" in text and "not collected for 80 days" in text
    assert "7 %" in text and "20 %" in text, text                # local groups read, sessions read
    assert page.locator("header a[download]").get_attribute("href") == "findings.csv"
    # hygiene: the posture rules, one opened with its findings, a counts rule per domain
    page.get_by_role("button", name="Hygiene").click()
    assert page.locator("tr.click").count() == 2
    page.locator("tr.click", has_text="Kerberoastable").click()
    assert "SVC@CORP.LOCAL" in page.inner_text("main")
    page.locator("tr.click", has_text="Old passwords").click()
    assert "counts objects per domain" in page.inner_text("main")
    assert not errors, errors
    browser.close()
# edge_label: a short name, checked with the rule
base = {"id": "r-x", "name": "x", "cypher": "MATCH p=(a)-[:Enroll]->(b) RETURN p", "items": "edges"}
assert not check_rule(dict(base, edge_label="ESC2"), "r-x.yaml")
assert any("edge_label" in x for x in check_rule(dict(base, edge_label="<b>x</b>"), "r-x.yaml"))
# edge_remediation: edge kind -> text, over the built-in lines
from eyehound_scanner.remedies import remedy, EDGE_REMEDIATION  # noqa: E402
assert not check_rule(dict(base, edge_remediation={"GenericAll": "Remove it."}), "r-x.yaml")
for bad in ({"Generic All": "x"}, {"GenericAll": ""}, {"GenericAll": 3}, ["GenericAll"]):
    assert any("edge_remediation" in x for x in check_rule(dict(base, edge_remediation=bad), "r-x.yaml")), bad
assert remedy({}, "DCSync") == EDGE_REMEDIATION["DCSync"] and remedy({}, "Enroll") is None and remedy({}, None) is None
assert remedy({"edge_remediation": {"DCSync": "ours"}}, "DCSync") == "ours"
print("report ok")
