import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from eyehound import EyeHound, BloodHoundError, IDENTITY_ITEM  # replaced by the whole library in build.py


def objects(eh, args):
    # a name can give several objects (same login in two forests): one result each, never a silent pick
    identifier = args.get("identifier")
    if not identifier:
        raise ValueError("identifier is required")
    found = eh.resolve(identifier, args.get("kind") or None)
    max_objects = arg_to_number(args.get("max_objects")) or 10
    note = ""
    if len(found) > max_objects:
        note = f"\n{len(found) - max_objects} more object(s) match {identifier!r}: use kind, or a full name, to narrow.\n"
        found = found[:max_objects]
    return found, note


def not_found(identifier):
    return CommandResults(readable_output=f"No BloodHound object found for **{identifier}**.")


def short(obj):
    return {k: obj.get(k) for k in ("name", "objectid", "kind", "domain", "tier_zero")}


# items of a list shown in the war room card; the card holds up to `limit` (500) of them in the context
SHOW = 20
# above this many, the hint does not offer to list them all in the war room
LIST_ALL_MAX = 5000


def item_rows(items):
    rows = []
    for i in items:
        row = {"name": i.get("name") or i.get("objectid"), "kind": i.get("kind"), "tier_zero": i.get("tier_zero")}
        if "rights" in i:
            row["rights"] = ", ".join(i["rights"])
        if "via" in i:
            row["via"] = ", ".join(i["via"])
        if i.get("default_group"):
            row["note"] = "large default group"
        rows.append(row)
    return rows


def relation_title(name, rel):
    title = f"{name}: {rel.get('count')}"
    if rel.get("tier_zero_holders"):
        title += f" (+ {rel['tier_zero_holders']} Tier Zero holders, not listed)"
    if rel.get("default_group_targets"):
        title += f" (+ {rel['default_group_targets']} through large default groups, not listed)"
    return title


def relations_markdown(rels, objectid, prefix, show=None):
    # one table per non-empty relation, the empty ones on one line; show caps the rows (the card), None shows all
    md, empty = [], []
    for name, rel in (rels or {}).items():
        if rel.get("error"):
            md.append(f"**{name}**: error, {rel['error']}")
        elif rel.get("skipped"):
            md.append(f"**{name}**: not listed ({rel['skipped']})")
        elif not rel.get("items"):
            counted = rel.get("count") or rel.get("tier_zero_holders") or rel.get("default_group_targets")
            empty.append(relation_title(name, rel) if counted else name)
        else:
            items = rel["items"]
            rows = item_rows(items[:show] if show else items)
            headers = ["name", "kind", "tier_zero"] + [h for h in ("rights", "via", "note") if any(h in r for r in rows)]
            md.append(tableToMarkdown(relation_title(name, rel), rows, headers=headers))
            more = []
            if show and len(items) > show:
                more.append(f"{len(items) - show} more in the context ({prefix}.{name}.items)")
            if rel.get("truncated"):
                more.append(f"all {rel['count']}: `!eyehound-relations identifier={objectid} relations={name} "
                            f"limit={rel['count']}`" if rel["count"] <= LIST_ALL_MAX else
                            f"{rel['count']} in all, too many to list here: see BloodHound")
            if more:
                md.append("... " + ", ".join(more))
    if empty:
        md.append("**Empty**: " + ", ".join(empty))
    return md


def path_line(path):
    if path.get("error"):
        return f"unknown ({path['error']})"
    if path.get("skipped") == "tier_zero":
        return "the object is Tier Zero"
    if path.get("text"):
        return f"`{path['text']}`"
    if path.get("skipped") == "default_group":
        return f"large default group, domain-wide path: `{path.get('default_group_text') or path.get('default_group_via')}`"
    if path.get("default_group_via"):
        return f"only through {path['default_group_via']} (domain-wide, every account has it)"
    return "none" if path.get("exists") is False else "unknown"


def resolve_command(eh, args):
    found = eh.resolve(args.get("identifier"), args.get("kind") or None)
    if not found:
        return not_found(args.get("identifier"))
    with_props = argToBoolean(args.get("properties", "false"))
    outputs = [dict(short(o), matched_on=o["matched_on"], **({"properties": o["properties"]} if with_props else {}))
               for o in found]
    return CommandResults(
        outputs_prefix="EyeHound.Object", outputs_key_field="objectid", outputs=outputs,
        readable_output=tableToMarkdown(f"EyeHound: {len(found)} object(s) for {args.get('identifier')}", outputs,
                                        headers=["name", "kind", "domain", "tier_zero", "matched_on", "objectid"]))


def summary_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    with_identities = argToBoolean(args.get("identities", "true"))
    limit = arg_to_number(args.get("limit")) or 500
    cards = [eh.summary(o, identities=with_identities, timeout=eh.timeout, limit=limit) for o in found]
    return CommandResults(outputs_prefix="EyeHound.Summary", outputs_key_field="objectid", outputs=cards,
                          readable_output="\n".join(card_markdown(c) for c in cards) + note)


def card_markdown(card):
    t0 = " - **Tier Zero**" if card.get("tier_zero") else ""
    md = [f"## {card['name']} ({card['kind']}{', ' + card['domain'] if card.get('domain') else ''}){t0}",
          f"**Path to Tier Zero**: {path_line(card['path_to_tier0'])}",
          f"**Risk flags**: {', '.join(card['risk_flags']) or 'none'}"]
    if card.get("relations"):
        md.append(f"**Relations** (first {SHOW} of each list, Tier Zero first)")
        md += relations_markdown(card["relations"], card["objectid"], "EyeHound.Summary.relations", show=SHOW)
    if card.get("identities") is not None:
        md.append(tableToMarkdown("Other accounts of the person", card["identities"],
                                  headers=["name", "kind", "domain", "confidence", "reason", "tier_zero"]))
    if card.get("related") is not None:
        related = [dict(r, links=", ".join(r["links"]), match_type=r["match"]["type"], match_value=r["match"]["value"])
                   for r in card["related"]]
        md.append(tableToMarkdown("Related objects", related,
                                  headers=["name", "kind", "confidence", "links", "match_type", "match_value"]))
    if card.get("errors"):
        md.append(f"**Errors**: {card['errors']}")
    md.append(f"Data as of {card.get('data_as_of')}")
    return "\n".join(md) + "\n"


def identities_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    outputs, md = [], []
    for o in found:
        if o["kind"] not in ("user", "azuser"):
            md.append(f"**{o['name']}** ({o['kind']}): not an account")
            continue
        identities = [{k: i[k] for k in IDENTITY_ITEM} for i in eh.identities(o)]
        # the incident context merges every run: identifier keeps the results of each search apart
        outputs.append(dict(identifier=args.get("identifier"), **short(o), identities=identities))
        md.append(tableToMarkdown(f"Other accounts of {o['name']} ({o['kind']})", identities,
                                  headers=["name", "kind", "domain", "confidence", "reason", "evidence", "tier_zero"]))
    return CommandResults(outputs_prefix="EyeHound.Identities", outputs_key_field=["identifier", "objectid"],
                          outputs=outputs, readable_output="\n".join(md) + note)


def footprint_command(eh, args):
    found = eh.footprint(args.get("identifier"), args.get("kind") or None,
                         strict=argToBoolean(args.get("strict", "false")), limit=arg_to_number(args.get("limit")) or 200)
    if not found:
        return CommandResults(readable_output=f"No object mentions **{args.get('identifier')}**.")
    outputs = [dict(identifier=args.get("identifier"), **short(o), match_type=o["match_type"], matches=o["matches"])
               for o in found]
    rows = [dict(o, field=o["matches"][0]["field"], value=o["matches"][0]["value"]) for o in outputs]
    return CommandResults(
        outputs_prefix="EyeHound.Footprint", outputs_key_field=["identifier", "objectid"], outputs=outputs,
        readable_output=tableToMarkdown(f"EyeHound: objects that mention {args.get('identifier')}", rows,
                                        headers=["name", "kind", "match_type", "field", "value", "tier_zero"]))


def path_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    outputs, md = [], []
    for o in found:
        r = eh.path_to_tier0(o, timeout=eh.timeout)
        path, default_group = r["path"] or {}, r["default_group_path"] or {}
        flat = {"exists": r["exists"], "scope": r["scope"], "length": path.get("length"), "text": path.get("text"),
                "default_group_via": default_group.get("via"), "default_group_text": default_group.get("text"),
                "skipped": r["skipped"], "error": r["error"]}
        outputs.append(dict(short(o), **flat, path=r["path"], default_group_path=r["default_group_path"]))
        md.append(f"**{o['name']}** ({o['kind']}): {path_line(flat)}")
    return CommandResults(outputs_prefix="EyeHound.Path", outputs_key_field="objectid", outputs=outputs,
                          readable_output="### EyeHound: path to Tier Zero\n" + "\n\n".join(md) + note)


def relations_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    names = argToList(args.get("relations")) or None
    limit = arg_to_number(args.get("limit")) or 500
    outputs, md = [], []
    for o in found:
        if o["kind"] not in ("user", "computer", "group", "azuser"):
            md.append(f"**{o['name']}** ({o['kind']}): no relation for this kind yet")
            continue
        rels = eh.relations(o, names, limit=limit)
        outputs.append(dict(short(o), relations=rels))
        # the full lists (up to limit): this is where the card's "... more" leads
        md.append(f"## {o['name']} ({o['kind']})")
        md += relations_markdown(rels, o["objectid"], "EyeHound.Relations.relations")
    return CommandResults(outputs_prefix="EyeHound.Relations", outputs_key_field="objectid", outputs=outputs,
                          readable_output="\n".join(md) + note)


COMMANDS = {
    "eyehound-resolve": resolve_command,
    "eyehound-summary": summary_command,
    "eyehound-identities": identities_command,
    "eyehound-footprint": footprint_command,
    "eyehound-path-to-tier0": path_command,
    "eyehound-relations": relations_command,
}


def client(params):
    proxies = handle_proxy()
    credentials = params.get("credentials") or {}
    timeout = arg_to_number(params.get("timeout")) or 60
    return EyeHound(params.get("url"), credentials.get("identifier"), credentials.get("password"),
                    verify=not argToBoolean(params.get("insecure", False)),
                    proxy=proxies.get("https") or proxies.get("http") or None, timeout=timeout)


def main():
    command = demisto.command()
    try:
        eh = client(demisto.params())
        if command == "test-module":
            eh.health()
            return_results("ok")
        elif command in COMMANDS:
            return_results(COMMANDS[command](eh, demisto.args()))
        else:
            raise NotImplementedError(f"command {command} is not implemented")
    except ValueError as e:
        return_error(f"EyeHound: {e}")
    except BloodHoundError as e:
        hint = " Check the URL and the API token." if e.status in (401, 403) else ""
        return_error(f"EyeHound: BloodHound API error: {e}.{hint}", error=e)
    except Exception as e:
        return_error(f"EyeHound: {command} failed: {type(e).__name__}: {e}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
