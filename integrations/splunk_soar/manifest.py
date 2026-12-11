import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from eyehound import KINDS, RELATIONS, IDENTITY_ITEM, __version__  # noqa: E402

# The Splunk SOAR app JSON (the app's metadata), built by build.py. The data paths come from the library's own
# constants, so they follow it: a new relation or identities field shows up in the SOAR playbook editor by itself.
APPID = "d210fea7-ee70-4cf9-b35b-a55453b0615c"      # never change it: SOAR replaces the app with the same appid
UPDATED = "2026-12-09T00:00:00.000000Z"             # bump with __version__: a fixed date keeps dist/ reproducible
VIEW = "eyehound_view.display"                      # one view for every action (eyehound_view.py)
ACCOUNT_KINDS = ["user", "azuser"]
RELATION_KINDS = ["user", "computer", "group", "azuser"]
OBJECT = [("name", "string", "Name"), ("objectid", "string", "Object ID"), ("kind", "string", "Kind"),
          ("domain", "string", "Domain"), ("tier_zero", "boolean", "Tier Zero")]
HOP = [("name", "string"), ("objectid", "string"), ("kind", "string"), ("tier_zero", "boolean"), ("edge", "string"),
       ("last_seen", "string")]
# a list of strings is declared with .* (rights.*), the way SOAR walks a list
ITEM = [("name", "string"), ("objectid", "string"), ("kind", "string"), ("tier_zero", "boolean")]


def param(description, data_type="string", order=0, required=False, **extra):
    return dict({"description": description, "data_type": data_type, "required": required, "order": order}, **extra)


def identifier(description, order=0):
    return param(description, required=True, primary=True, order=order, contains=["user name", "host name", "email"])


def kind(order, kinds=None):
    return param("Only this kind of object.", order=order, value_list=kinds or list(KINDS))


def max_objects(order):
    return param("Maximum number of objects when the identifier matches several.", "numeric", order, default=10)


def out(path, data_type="string", **extra):
    return dict({"data_path": path, "data_type": data_type}, **extra)


def outputs(params, data, summary):
    # every action: status, message, the parameters, the data, the summaries
    rows = [out("action_result.status", example_values=["success", "failed"])]
    rows += [out(f"action_result.parameter.{name}", p["data_type"]) for name, p in params.items()]
    rows += [out(f"action_result.data.*.{key}", t, column_name=label, column_order=i)
             for i, (key, t, label) in enumerate(OBJECT)]
    rows += [out(f"action_result.data.*.{path}", t) for path, t in data]
    rows += [out(f"action_result.summary.{key}", "numeric") for key in summary]
    rows += [out("action_result.message"), out("summary.total_objects", "numeric"),
             out("summary.total_objects_successful", "numeric")]
    return rows


def hops(prefix):
    return [(f"{prefix}.hops.*.{k}", t) for k, t in HOP]


def path_data(prefix=""):
    rows = [(f"{prefix}exists", "boolean"), (f"{prefix}scope", "string")]
    for p in ("path", "default_group_path"):
        rows += [(f"{prefix}{p}.length", "numeric"), (f"{prefix}{p}.text", "string")] + hops(f"{prefix}{p}")
    return rows + [(f"{prefix}default_group_path.via", "string"), (f"{prefix}skipped", "string"),
                   (f"{prefix}error", "string")]


def relation_data():
    rows = []
    for name in sorted({n for k in RELATIONS for n in RELATIONS[k]} | {"synced"}):
        base = f"relations.{name}"
        rows += [(f"{base}.count", "numeric"), (f"{base}.truncated", "boolean"), (f"{base}.skipped", "string"),
                 (f"{base}.error", "string")] + [(f"{base}.items.*.{k}", t) for k, t in ITEM]
    rows += [("relations.controllers.tier_zero_holders", "numeric"),
             ("relations.controllers.items.*.default_group", "boolean"),
             ("relations.controllers.items.*.rights.*", "string"),
             ("relations.controllables.default_group_targets", "numeric"),
             ("relations.controllables.items.*.rights.*", "string"),
             ("relations.controllables.items.*.via.*", "string"),
             ("relations.synced.items.*.collected", "boolean")]
    return rows


def identity_data(prefix):
    types = {"tier_zero": "boolean", "collected": "boolean"}
    return [(f"{prefix}.*.{k}", types.get(k, "string")) for k in IDENTITY_ITEM]


def summary_data():
    card = [(f"path_to_tier0.{k}", t) for k, t in (("exists", "boolean"), ("scope", "string"), ("length", "numeric"),
                                                    ("text", "string"), ("default_group_via", "string"),
                                                    ("skipped", "string"), ("error", "string"))]
    card += [(f"path_to_tier0.hops.*.{k}", t) for k, t in (("name", "string"), ("kind", "string"),
                                                           ("tier_zero", "boolean"), ("edge", "string"))]
    card += relation_data()                      # the card's relations: same shape as get relations
    card += [("risk_flags.*", "string")] + identity_data("identities")
    card += [(f"related.*.{k}", t) for k, t in (("name", "string"), ("objectid", "string"), ("kind", "string"),
                                                ("tier_zero", "boolean"), ("confidence", "string"),
                                                ("links.*", "string"), ("match.field", "string"),
                                                ("match.value", "string"), ("match.type", "string"))]
    return card + [("data_as_of", "string")] + [(f"errors.{k}", "string") for k in (
        "path", "relations", "identities", "related", "related_links", "same_email", "data_as_of")]


def action(name, ident, description, params, data, summary, title, verbose=""):
    return {"action": name, "identifier": ident, "description": description, "verbose": verbose,
            "type": "investigate", "read_only": True, "parameters": params,
            "output": outputs(params, data, summary),
            "render": {"type": "custom", "view": VIEW, "width": 12, "height": 5, "title": title}, "versions": "EQ(*)"}


ANY = "jdoe, CORP\\jdoe, jdoe@corp.local, SRV01, SRV01$, srv01.corp.local, a UPN, an email, a SID or a GUID."


def manifest():
    return {
        "appid": APPID,
        "name": "EyeHound",
        "description": "Enrichment from BloodHound CE: path to Tier Zero, sessions and admin rights, the other "
                       "accounts of a person, the objects that mention a login. Read-only.",
        "type": "information",
        "product_vendor": "SpecterOps",
        "product_name": "BloodHound CE",
        "product_version_regex": ".*",
        "publisher": "EyeHound",
        "license": "Copyright (c) EyeHound",
        "app_version": __version__,
        "utctime_updated": UPDATED,
        "package_name": "phantom_eyehound",
        "main_module": "eyehound_connector.py",
        "min_phantom_version": "6.2.0",
        "python_version": "3.9, 3.13",
        "fips_compliant": False,
        "logo": "logo_eyehound.png",
        "logo_dark": "logo_eyehound.png",
        "latest_tested_versions": ["BloodHound CE 9.3", "BloodHound CE 9.10.1", "BloodHound CE 9.11.0"],
        "configuration": {
            "base_url": param("BloodHound URL, without /api (https://bloodhound.corp.local)", required=True,
                              order=0),
            "token_id": param("API token ID (a Read-Only BloodHound user)", required=True, order=1),
            "token_key": param("API token key", "password", order=2, required=True),
            "verify_server_cert": param("Verify the server certificate", "boolean", order=3, default=True),
            "timeout": param("Timeout of each BloodHound call, in seconds", "numeric", order=4, default=60),
        },
        "actions": [
            {"action": "test connectivity", "identifier": "test_connectivity",
             "description": "Validate the asset configuration (GET /api/v2/self)", "verbose": "",
             "type": "test", "read_only": True, "parameters": {}, "output": [], "versions": "EQ(*)"},
            action("get summary", "summary",
                   "One card per object: path to Tier Zero, relations, risk flags, other accounts, related objects",
                   {"identifier": identifier(ANY + " Several matching objects give one card each."),
                    "kind": kind(1),
                    "identities": param("Search the other accounts of the person (slowest part)", "boolean", 2,
                                        default=True),
                    "max_objects": max_objects(3),
                    "limit": param("Maximum items per relation list (the view shows 20, the rest folded)", "numeric",
                                   4, default=500)},
                   summary_data(), ["objects", "more_objects"], "Summary"),
            action("resolve identifier", "resolve", "The BloodHound objects matching an identifier",
                   {"identifier": identifier(ANY), "kind": kind(1),
                    "properties": param("Also return the BloodHound properties", "boolean", 2, default=False)},
                   [("matched_on", "string")], ["objects"], "Objects"),
            action("get identities", "identities", "The other accounts of the person, with a confidence",
                   {"identifier": identifier(ANY + " Several matching accounts give one result each."),
                    "kind": kind(1, ACCOUNT_KINDS), "max_objects": max_objects(2)},
                   identity_data("identities"), ["objects", "more_objects"], "Other accounts"),
            action("get footprint", "footprint",
                   "Objects whose name, login, UPN, email or description mention a login",
                   {"identifier": identifier("Any form resolve accepts, reduced to the bare name (3 characters or "
                                             "more)."),
                    "kind": kind(1),
                    "strict": param("Drop partial matches (the name glued to other letters, jdoe45)", "boolean", 2,
                                    default=False),
                    "limit": param("Maximum objects per kind", "numeric", 3, default=200)},
                   [("match_type", "string"), ("matches.*.field", "string"), ("matches.*.value", "string"),
                    ("matches.*.type", "string")], ["objects"], "Objects that mention it"),
            action("get path to tier zero", "path_to_tier0",
                   "Shortest attack path to Tier Zero, the object's own domain first",
                   {"identifier": identifier(ANY), "kind": kind(1), "max_objects": max_objects(2)},
                   path_data(), ["objects", "more_objects", "with_path"], "Path to Tier Zero"),
            action("get relations", "relations", "Sessions, admin rights, memberships, controllers, controllables, "
                                                 "synced twin...",
                   {"identifier": identifier(ANY), "kind": kind(1, RELATION_KINDS),
                    "relations": param("Comma-separated relation names (sessions, admin_rights, memberships, "
                                       "controllers, controllables, synced, members, admin_users, rdp_rights...). "
                                       "Default: the default ones of the kind", order=2),
                    "limit": param("Maximum items per relation", "numeric", 3, default=500),
                    "max_objects": max_objects(4)},
                   relation_data(), ["objects", "more_objects"], "Relations"),
        ],
    }
