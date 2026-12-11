# The custom view of every action: the same content as the XSOAR war room entries, as cards with lines and tables.
# SOAR calls display() with the action name and the runs; views/eyehound.html draws what it puts in the context.


def text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


# rows shown in a table; the rest goes in a "N more" block the user opens (the action data holds them all)
SHOW = 20


def table(title, headers, rows, show=None, note=""):
    rows = [[text(c) for c in row] for row in rows]
    return {"title": title, "headers": headers, "rows": rows[:show] if show else rows,
            "more_rows": rows[show:] if show else [], "note": note}


def relation_title(name, rel):
    title = f"{name}: {rel.get('count')}"
    if rel.get("tier_zero_holders"):
        title += f" (+ {rel['tier_zero_holders']} Tier Zero holders, not listed)"
    if rel.get("default_group_targets"):
        title += f" (+ {rel['default_group_targets']} through large default groups, not listed)"
    return title


def relation_parts(rels, objectid):
    # one table per non-empty relation (first SHOW rows, the rest folded), the empty ones on one line
    lines, tables, empty = [], [], []
    for name, rel in (rels or {}).items():
        if rel.get("error"):
            lines.append((name, f"error, {rel['error']}"))
        elif rel.get("skipped"):
            lines.append((name, f"not listed ({rel['skipped']})"))
        elif not rel.get("items"):
            counted = rel.get("count") or rel.get("tier_zero_holders") or rel.get("default_group_targets")
            empty.append(relation_title(name, rel) if counted else name)
        else:
            items = rel["items"]
            extra = [h for h in ("rights", "via") if any(h in i for i in items)]
            note_col = any(i.get("default_group") for i in items)
            rows = [[i.get("name") or i.get("objectid"), i.get("kind"), i.get("tier_zero")] + [i.get(h) for h in extra]
                    + (["large default group" if i.get("default_group") else ""] if note_col else []) for i in items]
            headers = ["name", "kind", "tier zero"] + extra + (["note"] if note_col else [])
            note = (f"{rel['count']} in all, {len(items)} here: run get relations with identifier {objectid}, "
                    f"relations {name}, limit {rel['count']}" if rel.get("truncated") else "")
            tables.append(table(relation_title(name, rel), headers, rows, show=SHOW, note=note))
    if empty:
        lines.append(("Empty", ", ".join(empty)))
    return lines, tables


def path_line(path):
    # path = the flat path of a summary card ({exists, text, default_group_via, default_group_text, skipped, error})
    if path.get("error"):
        return f"unknown ({path['error']})"
    if path.get("skipped") == "tier_zero":
        return "the object is Tier Zero"
    if path.get("text"):
        return path["text"]
    if path.get("skipped") == "default_group":
        return ("large default group, domain-wide path: "
                f"{path.get('default_group_text') or path.get('default_group_via')}")
    if path.get("default_group_via"):
        return f"only through {path['default_group_via']} (domain-wide, every account has it)"
    return "none" if path.get("exists") is False else "unknown"


def title(item):
    where = f", {item['domain']}" if item.get("domain") else ""
    return f"{item.get('name')} ({item.get('kind')}{where})" + (" - Tier Zero" if item.get("tier_zero") else "")


def summary_card(card):
    lines = [("Path to Tier Zero", path_line(card.get("path_to_tier0") or {})),
             ("Risk flags", text(card.get("risk_flags")) or "none")]
    tables = []
    if card.get("relations"):
        relation_lines, tables = relation_parts(card["relations"], card.get("objectid"))
        lines += relation_lines
    if card.get("identities") is not None:
        tables.append(table("Other accounts of the person", ["name", "kind", "domain", "confidence", "reason",
                                                             "tier zero"],
                            [[i["name"], i["kind"], i["domain"], i["confidence"], i["reason"], i["tier_zero"]]
                             for i in card["identities"]]))
    if card.get("related") is not None:
        tables.append(table("Related objects", ["name", "kind", "confidence", "links", "match type", "match value"],
                            [[r["name"], r["kind"], r["confidence"], r["links"], r["match"]["type"],
                              r["match"]["value"]] for r in card["related"]]))
    if card.get("errors"):
        lines.append(("Errors", "; ".join(f"{k}: {v}" for k, v in card["errors"].items())))
    lines.append(("Data as of", text(card.get("data_as_of"))))
    return {"title": title(card), "lines": lines, "tables": tables}


def path_card(item):
    path, default_group = item.get("path") or {}, item.get("default_group_path") or {}
    flat = {"exists": item.get("exists"), "text": path.get("text"), "default_group_via": default_group.get("via"),
            "default_group_text": default_group.get("text"), "skipped": item.get("skipped"),
            "error": item.get("error")}
    # a path through a large default group is a domain issue (the scanner's): shown only when it is the only one
    lines = [("Path to Tier Zero", path_line(flat))]
    if path:
        lines.append(("Length", text(path.get("length"))))
    return {"title": title(item), "lines": lines, "tables": []}


def relations_card(item):
    lines, tables = relation_parts(item.get("relations"), item.get("objectid"))
    return {"title": title(item), "lines": lines, "tables": tables}


def identities_card(item):
    rows = [[i["name"], i["kind"], i["domain"], i["confidence"], i["reason"], i["evidence"], i["tier_zero"]]
            for i in item.get("identities") or []]
    return {"title": title(item), "lines": [] if rows else [("Other accounts", "none found")],
            "tables": [table("Other accounts of the person", ["name", "kind", "domain", "confidence", "reason",
                                                              "evidence", "tier zero"], rows)] if rows else []}


def one_table(name, headers, row):
    # actions whose items fit one table: a single card for all of them
    def build(data):
        return [{"title": "", "lines": [], "tables": [table(name, headers, [row(d) for d in data])]}] if data else []
    return build


CARDS = {
    "get summary": lambda data: [summary_card(d) for d in data],
    "get path to tier zero": lambda data: [path_card(d) for d in data],
    "get relations": lambda data: [relations_card(d) for d in data],
    "get identities": lambda data: [identities_card(d) for d in data],
    "resolve identifier": one_table("Objects", ["name", "kind", "domain", "tier zero", "matched on", "objectid"],
                                    lambda d: [d["name"], d["kind"], d["domain"], d["tier_zero"], d["matched_on"],
                                               d["objectid"]]),
    "get footprint": one_table("Objects that mention it", ["name", "kind", "match type", "field", "value",
                                                           "tier zero"],
                               lambda d: [d["name"], d["kind"], d["match_type"], d["matches"][0]["field"],
                                          d["matches"][0]["value"], d["tier_zero"]]),
}


def display(provides, all_app_runs, context):
    context["results"] = results = []
    for summary, action_results in all_app_runs:
        for result in action_results:
            data = result.get_data() or []
            try:
                cards = CARDS[provides](data)
            except Exception as e:      # a view must never break the page: show the message and the reason
                cards = [{"title": "", "lines": [("View error", f"{type(e).__name__}: {e}")], "tables": []}]
            results.append({"identifier": (result.get_param() or {}).get("identifier"),
                            "failed": not result.get_status(), "message": result.get_message(), "cards": cards})
    return "views/eyehound.html"
