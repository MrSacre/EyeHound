import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from eyehound import EyeHound, BloodHoundError

eh = EyeHound("http://127.0.0.1:1", "id", "key", retries=0)
ME = "S-1-5-21-1-1105"
jdoe = {"name": "JDOE@ACME.LOCAL", "objectid": ME, "kind": "user", "domain": "ACME.LOCAL", "tier_zero": False,
            "properties": {"hasspn": True, "pwdneverexpires": True, "admincount": False, "dontreqpreauth": False,
                           "sidhistory": [], "domainsid": "S-1-5-21-1"}}
CALLS = []

def slow(value, name):
    def fn(*a, **k):
        CALLS.append(name); time.sleep(0.3); return value
    return fn

HOPS = [{"name": "JDOE@ACME.LOCAL", "objectid": ME, "kind": "user", "tier_zero": False, "edge": "MemberOf", "last_seen": "x"},
        {"name": "ACME.LOCAL", "objectid": "S-1-5-21-1", "kind": "domain", "tier_zero": True, "edge": None, "last_seen": None}]
eh.path_to_tier0 = slow({"exists": True, "scope": "same_domain",
                         "path": {"length": 1, "hops": HOPS, "text": "JDOE -[MemberOf]-> ACME.LOCAL"},
                         "default_group_path": None, "skipped": None, "error": None}, "path")
ASKED = []
def fake_relations(obj, names=None, limit=500):
    ASKED.append((names, limit)); CALLS.append("relations"); time.sleep(0.3)
    item = lambda i: {"name": f"G{i}@X", "objectid": f"S-1-5-21-1-{i}", "kind": "group", "tier_zero": False}
    data = {"sessions": {"count": 3, "truncated": False, "items": [item(1)]},
            "admin_rights": {"count": 1, "truncated": False, "items": [item(2)]},
            "memberships": {"count": 499, "truncated": False, "items": [item(i) for i in range(min(499, limit))]},
            "controllers": {"count": 147, "truncated": False, "items": []},
            "controllables": {"count": 0, "truncated": False, "default_group_targets": 33, "items": []},
            "synced": {"count": 0, "truncated": False, "items": []}}
    return data
eh.relations = fake_relations
CONTROLLED = {"S-1-5-21-2-4001"}
def fake_controlled(objectid, targets):
    CALLS.append("controlled"); time.sleep(0.3)
    assert objectid == ME and ME not in targets
    return CONTROLLED & set(targets)
eh._controlled = fake_controlled
eh.identities = slow([{"name": "JDOE@AG.LOCAL", "objectid": "S-1-5-21-2-2201", "kind": "user", "domain": "AG.LOCAL",
                       "tier_zero": False, "confidence": "medium", "reason": "same_login", "evidence": "x", "collected": True, "properties": {"a": 1}}],
                     "identities")
eh._data_as_of = slow("2026-11-23T05:00:00Z", "as_of")
FP = []
def fake_footprint(term, kind=None, strict=False, limit=200):
    FP.append((term, kind, strict, limit)); time.sleep(0.3)
    obj = lambda name, oid, kind, field, value, mt="word": {"name": name, "objectid": oid, "kind": kind, "tier_zero": False,
        "match_type": mt, "matches": [{"field": field, "value": value, "type": mt}], "properties": {}}
    return [obj("JDOE@ACME.LOCAL", ME, "user", "name", "JDOE@ACME.LOCAL", "exact"),        # the object itself
            obj("JDOE@AG.LOCAL", "S-1-5-21-2-2201", "user", "name", "JDOE@AG.LOCAL", "exact"),  # already an identity
            obj("LT15-JDOE-DSY.ACME.LOCAL", "S-1-5-21-1-3009", "computer", "name", "LT15-JDOE-DSY.ACME.LOCAL"),
            obj("SVC_SECOPS@AG.LOCAL", "S-1-5-21-2-4001", "user", "description", "Resp: JDOE - secops")]
eh.footprint = fake_footprint

start = time.perf_counter(); card = eh.summary(jdoe); took = time.perf_counter() - start
import json; print(json.dumps(card, indent=2))
assert took < 0.8, took                     # parts in parallel; footprint then the control query: 0.6 s
assert ASKED == [(None, 500)]          # the default relations, controllables included (exact), limit 500
assert card["path_to_tier0"] == {"exists": True, "scope": "same_domain", "length": 1,
                                 "text": "JDOE -[MemberOf]-> ACME.LOCAL",
                                 "hops": [{"name": "JDOE@ACME.LOCAL", "kind": "user", "tier_zero": False, "edge": "MemberOf"},
                                          {"name": "ACME.LOCAL", "kind": "domain", "tier_zero": True, "edge": None}],
                                 "default_group_via": None, "skipped": None, "error": None}
assert list(card) == ["name", "objectid", "kind", "domain", "tier_zero", "path_to_tier0", "relations", "risk_flags",
                      "identities", "related", "data_as_of", "errors"]                       # every key, every case
assert card["relations"]["memberships"]["count"] == 499 and len(card["relations"]["memberships"]["items"]) == 499
assert card["relations"]["controllables"] == {"count": 0, "truncated": False, "default_group_targets": 33, "items": []}
assert list(card["relations"]) == ["sessions", "admin_rights", "memberships", "controllers", "controllables", "synced"]
assert card["risk_flags"] == ["hasspn", "pwdneverexpires"]
assert card["identities"] == [{"name": "JDOE@AG.LOCAL", "objectid": "S-1-5-21-2-2201", "kind": "user",
                               "domain": "AG.LOCAL", "tier_zero": False, "confidence": "medium", "reason": "same_login",
                               "evidence": "x", "collected": True}]                     # as identities(), no properties
assert card["errors"] == {}
assert FP == [("jdoe", None, False, 50)]
assert [r["name"] for r in card["related"]] == ["SVC_SECOPS@AG.LOCAL", "LT15-JDOE-DSY.ACME.LOCAL"]
assert card["related"][0]["confidence"] == "high" and card["related"][0]["links"] == ["controls"]   # controlled
assert card["related"][1]["confidence"] == "medium" and card["related"][1]["links"] == []

CALLS.clear(); card = eh.summary(jdoe, identities=False)
assert card["identities"] is None and "identities" not in CALLS
assert {r["name"] for r in card["related"]} == {"JDOE@AG.LOCAL", "LT15-JDOE-DSY.ACME.LOCAL", "SVC_SECOPS@AG.LOCAL"}
print("identities=False ok")

# built-in account: what mentions "administrator" is not its own, no footprint
FP.clear(); card = eh.summary(dict(jdoe, name="ADMINISTRATOR@ACME.LOCAL", objectid="S-1-5-21-1-500"))
assert card["related"] is None and FP == [] and card["identities"] is not None
print("built-in ok")

# a part fails: the others are still there
def boom(*a, **k): raise BloodHoundError(500, "POST", "/x", "boom")
eh.relations = boom
card = eh.summary(jdoe, identities=False)
assert card["relations"] is None and "relations" in card["errors"] and card["path_to_tier0"]["exists"]
eh.relations = fake_relations

# the control query fails: related is still there, without the control links
def boom_controlled(objectid, targets): raise BloodHoundError(500, "POST", "/cypher", "boom")
eh._controlled = boom_controlled
card = eh.summary(jdoe, identities=False)
assert "related_links" in card["errors"] and {r["confidence"] for r in card["related"]} == {"medium"}
eh._controlled = fake_controlled

# the card's limit goes to relations()
ASKED.clear()
card = eh.summary(jdoe, identities=False, limit=20)
assert ASKED == [(None, 20)] and len(card["relations"]["memberships"]["items"]) == 20
print("error isolation ok")

# _controlled reads the last edge of each path: the right, never MemberOf
eh2 = EyeHound("http://127.0.0.1:1", "id", "key", retries=0)
eh2.cypher = lambda query, include_properties=True, timeout=None: {
    "nodes": {"1": {"objectId": ME}, "2": {"objectId": "S-1-5-21-1-1200"}, "3": {"objectId": "S-1-5-21-2-4001"},
              "4": {"objectId": "S-1-5-21-1-3009"}},
    "edges": [{"source": "1", "target": "2", "kind": "MemberOf"}, {"source": "2", "target": "3", "kind": "GenericAll"},
              {"source": "1", "target": "4", "kind": "MemberOf"}], "literals": []}
assert eh2._controlled(ME, ["S-1-5-21-2-4001", "S-1-5-21-1-3009"]) == {"S-1-5-21-2-4001"}
print("controlled parsing ok")

# risk flags
def flags(kind, name, objectid="S-1-5-21-1-3001", tier_zero=False, **props):
    return eh._risk_flags({"kind": kind, "name": name, "objectid": objectid, "tier_zero": tier_zero, "properties": props})
assert flags("user", "KRBTGT@X", "S-1-5-21-1-502", hasspn=True) == []
assert flags("computer", "DC01.X", unconstraineddelegation=True, isdc=True, haslaps=False, samaccountname="DC01$") == []
assert flags("computer", "SRV01.X", unconstraineddelegation=True, haslaps=False, samaccountname="SRV01$") == ["unconstraineddelegation", "no_laps"]
assert flags("computer", "ADMINISTRATOR.X", samaccountname="MINER$") == ["name_mismatch"]
assert flags("computer", "VERYLONGHOSTNAME01.X", samaccountname="VERYLONGHOSTNAM$") == []          # 15-char cut
assert flags("user", "A@X", sidhistory=["S-1-5-21-9-500"], passwordnotreqd=True) == ["passwordnotreqd", "sidhistory"]
assert flags("azuser", "A@T", hasspn=True) == []
assert flags("user", "A@X", admincount=True) == ["admincount"]
assert flags("user", "DA@X", admincount=True, tier_zero=True) == []                     # admin now: no news
print("risk flags ok")

# group: no identities call, relations still used
eh.relations = slow({"members": {"count": 12, "items": []}, "admin_rights": {"count": 0, "items": []},
                     "controllers": {"count": 2, "items": []}}, "relations")
CALLS.clear()
card = eh.summary({"name": "HELPDESK@X", "objectid": "S-1-5-21-1-1200", "kind": "group", "domain": "X", "tier_zero": False,
                   "properties": {"admincount": True}})
assert "identities" not in CALLS and card["related"] is None and card["identities"] is None and card["relations"]["members"]["count"] == 12 and card["risk_flags"] == ["admincount"]
print("group ok")

# confidence of related objects from the graph
def m(name, oid, kind, mt="word", field="name"):
    return {"name": name, "objectid": oid, "kind": kind, "tier_zero": False, "match_type": mt,
            "matches": [{"field": field, "value": name, "type": mt}]}
mentions = [m("LT15-JDO14-DSY", "C1", "computer"), m("JDO14-VMADMIN", "C2", "computer"),
            m("ISEJDO14JMP01V", "C3", "computer", "partial"), m("XJDO145", "C4", "computer", "partial"),
            m("SCV_SECOPS", "U1", "user", field="description"), m("SVC_OWNED", "U2", "user", field="description"),
            m("PT_JDO14", "U3", "user"), m("JDO14", "ME", "user", "exact")]
relations = {"sessions": {"items": [{"objectid": "C1"}]},
             "admin_rights": {"items": [{"objectid": "C1"}, {"objectid": "C3"}]}}
related = eh._related(mentions, relations, {"U2"}, {"ME", "U3"})
for r in related:
    print(f"  {r['confidence']:8} {r['name']:16} {r['match']['type']:8} {r['links']}")
got = {r["name"]: (r["confidence"], r["links"]) for r in related}
assert got["LT15-JDO14-DSY"] == ("certain", ["admin", "session"])
assert got["ISEJDO14JMP01V"] == ("certain", ["admin"])                      # partial, confirmed by the graph
assert got["SVC_OWNED"] == ("high", ["controls"])
assert got["JDO14-VMADMIN"] == ("medium", []) and got["SCV_SECOPS"] == ("medium", [])
assert got["XJDO145"] == ("low", [])
assert "PT_JDO14" not in got and "JDO14" not in got                          # identities and the object itself
assert [r["confidence"] for r in related] == ["certain", "certain", "high", "medium", "medium", "low"]
print("related confidence ok")

# emails: the login inside someone else's email says nothing, the account's own address does
def mm(name, oid, kind, matches):
    best = matches[0]
    return {"name": name, "objectid": oid, "kind": kind, "tier_zero": False, "match_type": best["type"],
            "matches": matches}
mentions = [
    mm("TOTO@X", "E1", "user", [{"field": "email", "value": "toto.sokaterre@x.com", "type": "partial"}]),
    mm("TITI@X", "E2", "user", [{"field": "email", "value": "titi.sok@x.com", "type": "word"}]),
    mm("ADM-SOK@X", "E3", "user", [{"field": "email", "value": "adm.sok@x.com", "type": "word"}]),       # graph link
    mm("SOK-PC.X", "E4", "computer", [{"field": "name", "value": "SOK-PC.X", "type": "word"},
                                      {"field": "email", "value": "sok@x.com", "type": "exact"}]),
]
same = [dict(mm("SVC_SOK@X", "E5", "user", [{"field": "email", "value": "sok.ok@corp.com", "type": "exact"}]),
             match_type="exact", match_value="sok.ok@corp.com"),
        dict(mm("SOKO@PARTNER", "E6", "user", [{"field": "email", "value": "sok.ok@partner.com", "type": "local_part"}]),
             match_type="local_part", match_value="sok.ok@partner.com"),
        dict(mm("TITI@X", "E2", "user", [{"field": "email", "value": "x", "type": "exact"}]), match_type="exact",
             match_value="sok.ok@corp.com"),                              # also a mention: the best level wins
        dict(mm("ME@X", "ME", "user", [{"field": "email", "value": "sok.ok@corp.com", "type": "exact"}]),
             match_type="exact", match_value="sok.ok@corp.com")]                 # the object itself
related = eh._related(mentions, {"admin_rights": {"items": [{"objectid": "E3"}]}}, set(), {"ME"}, same)
got = {r["name"]: (r["confidence"], r["match"]["field"], r["match"]["type"]) for r in related}
for r in related:
    print(f"  {r['confidence']:8} {r['name']:14} {r['match']['field']:12} {r['match']['type']:10} {r['links']}")
assert all(list(r) == ["name", "objectid", "kind", "tier_zero", "confidence", "links", "match"] for r in related)
assert "TOTO@X" not in got                                               # login glued inside another email
assert got["ADM-SOK@X"] == ("certain", "email", "word")                  # email only, but admin on it
assert got["SOK-PC.X"] == ("medium", "name", "word")                     # the name counts, not the email
assert got["SVC_SOK@X"] == ("high", "email", "exact")
assert got["SOKO@PARTNER"] == ("medium", "email", "local_part")
assert got["TITI@X"] == ("high", "email", "exact")                       # same address beats a dropped mention
assert "ME@X" not in got
print("email rules ok")

# _same_email: STARTS WITH "<local>@" per label, classified exact / local_part
eh3 = EyeHound("http://127.0.0.1:1", "id", "key", retries=0)
SEEN = []
def fake_cypher(query, include_properties=True, timeout=None):
    SEEN.append(query)
    if "(n:User)" not in query:
        return {"nodes": {}, "edges": [], "literals": []}
    return {"nodes": {"1": {"label": "A@X", "objectId": "S-1-5-21-1-1", "properties": {"email": "Sok.Ok@Corp.com"}},
                      "2": {"label": "B@P", "objectId": "S-1-5-21-2-2", "properties": {"email": "sok.ok@partner.com"}}},
            "edges": [], "literals": []}
eh3.cypher = fake_cypher
found = eh3._same_email("sok.ok@corp.com")
assert {(f["name"], f["match_type"]) for f in found} == {("A@X", "exact"), ("B@P", "local_part")}
assert len(SEEN) == 3 and all('STARTS WITH "sok.ok@"' in q for q in SEEN)
assert eh3._same_email("ab@corp.com") == []
print("same_email ok")

# summary: the email task runs only when the account has a valid email
CALLS.clear()
eh._same_email = slow([], "same_email")
eh.summary(dict(jdoe, properties=dict(jdoe["properties"], email="john.d@corp.com")), identities=False)
assert "same_email" in CALLS
CALLS.clear()
eh.summary(dict(jdoe, properties=dict(jdoe["properties"], email='bad" OR 1=1')), identities=False)
assert "same_email" not in CALLS
print("summary email task ok")
print("all good")
