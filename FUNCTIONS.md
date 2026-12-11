# EyeHound functions

This page describes what the library does, with one section per function that gives its input, its output and a
full example. Unless said otherwise, the examples are real outputs on the SpecterOps sample data (BloodHound CE
v9.10). The `properties` are cut to a few keys and the long SIDs are shortened to `S-1-5-21-...-2203`. The library
works on BloodHound CE 9.3, 9.10.1 and 9.11.0, and the supported versions are listed in [Compatibility](#compatibility) at
the end.

[resolve](#resolve), [footprint](#footprint), [identities](#identities), [path_to_tier0](#path_to_tier0), [relations](#relations), [summary](#summary), [Compatibility](#compatibility)

In Cortex XSIAM / XSOAR, each function is a `!eyehound-*` command whose output goes into the context, with a few
additions specific to the platform that are explained in [integrations/xsiam](integrations/xsiam/README.md).

## Setup

```python
from eyehound import EyeHound

eh = EyeHound("https://bloodhound.corp", token_id, token_key, verify=True, proxy=None)
eh = EyeHound.from_env()   # BH_URL, BH_TOKEN_ID, BH_TOKEN_KEY, BH_VERIFY_TLS, BH_PROXY
```

The library raises a `ValueError` when the input is wrong, and a `BloodHoundError` (with the HTTP status in
`.status`) when the BloodHound API fails.

`EyeHound` is also a signed client of the BloodHound API, and it has a few helpers you can use in your own scripts:

| Call | What it returns |
|---|---|
| `eh.cypher(query, include_properties=True)` | `{nodes, edges, literals}`, which is empty when the query finds nothing (BloodHound answers with a 404 in that case) |
| `eh.get(path, **params)`, `eh.post(path, body)` | the raw JSON of any route of the BloodHound API, with the request signed |
| `eh.traversable_edges()` | the edge kinds that BloodHound follows for attack paths, read from BloodHound when its OpenGraph flag is on, and otherwise taken from the built-in list |
| `eh.health()` | the user of the API token (`/api/v2/self`), which is a quick way to check the URL, the token and the clock |

The values that the library uses in its rules are named constants, in one block at the top of `eyehound.py`. Their
defaults were checked on the sample and on a big multi-forest instance:

| Constant | Default | What it does |
|---|---|---|
| `PAGE_SIZE` | 500 | the number of items per page on the list routes of BloodHound. BloodHound builds the whole list at every call, so a page of 500 costs the same as a page of 20 |
| `CARD_LIMIT` | 500 | the number of items per list in the `summary` card |
| `DISPLAYNAME_MIN_WORDS` | 2 | the number of words a display name needs before `identities` compares it, so that a first name alone is never used |
| `DISPLAYNAME_MIN_CHARS` | 5 | the same, as a minimum length |

## resolve

`resolve` finds the accounts, computers and groups behind a name, in every AD domain and in Entra. A name can match
several objects, for example the same login in several forests. In that case they are all returned, and the library
never picks one without telling you.

**Input**: `resolve(identifier, kind=None)`

| Parameter | What it is |
|---|---|
| `identifier` | 1 to 256 characters, such as `jdoe`, `jdoe@domain.fqdn`, `DOMAIN\jdoe`, `SRV01`, `SRV01$`, `srv01.domain.fqdn`, a UPN (AD or Entra), an email (of an AD or Entra user, used when neither the name nor the UPN matches), a SID or a GUID |
| `kind` | `user`, `computer`, `group` (AD), `azuser`, `azgroup`, `azdevice` (Entra), or None to search all of them |

**Output**: a list of objects, with AD first and sorted by name inside each kind, and at most 100 per kind. The list
is empty (`[]`) when nothing matches.

| Field | What it contains |
|---|---|
| `name`, `objectid`, `kind`, `domain` | the identity of the object (`domain` is None for Entra) |
| `tier_zero` | whether BloodHound counts the object as Tier Zero (None if BloodHound does not say) |
| `matched_on` | how the identifier matched, see below |
| `properties` | the BloodHound properties of the object, as BloodHound gives them |

`matched_on` can take these values:
- `name` when the full BloodHound name matched (`jdoe@corp.local`, `srv01.corp.local`, an Entra UPN);
- `short_name` when the login or the host name matched, in any domain (`jdoe`, `SRV01`);
- `netbios` for `DOMAIN\jdoe`, searched in every domain that has that NetBIOS name (it is unique in a forest, but not
  across forests);
- `upn`, `email` or `objectid`;
- `samaccountname` for a `SRV01$` whose BloodHound name is different. The name of a computer comes from its
  `dNSHostName`, which can be changed, as in the Certifried attack.

The `properties` are the data of BloodHound and do not follow the format of EyeHound. Their keys depend on the
collector and its version, and the dates are epoch seconds for AD (`0` or `-1` mean never) and ISO strings for Entra.

**Example**

```python
eh.resolve("scott")
[
  {
    "name": "SCOTT@PHANTOM.CORP",
    "objectid": "S-1-5-21-...-2143",
    "kind": "user",
    "domain": "PHANTOM.CORP",
    "tier_zero": False,
    "properties": {"samaccountname": "Scott", "enabled": True, "admincount": True, "pwdneverexpires": True,
                   "pwdlastset": 1675863387, "distinguishedname": "CN=SCOTT,OU=USERS,OU=TIER1,DC=PHANTOM,DC=CORP", ...},
    "matched_on": "short_name"
  },
  {
    "name": "SCOTT@PHANTOMCORP.ONMICROSOFT.COM",
    "objectid": "8997E679-9179-43A3-AB1A-9E770686DE3E",
    "kind": "azuser",
    "domain": None,
    "tier_zero": False,
    "properties": {"userprincipalname": "scott@phantomcorp.onmicrosoft.com", "onpremid": "S-1-5-21-...-2143",
                   "tenantid": "6C12B0B0-B2CC-4A73-8252-0B94BFCA2145", "pwdlastset": "2023-02-08T05:36:58Z", ...},
    "matched_on": "short_name"
  }
]
```

Other cases:
```python
eh.resolve("administrator")   # 4 objects: ADMINISTRATOR@GHOST.CORP, @PHANTOM.CORP, @WRAITH.CORP (users, short_name)
                              # and the computer named ADMINISTRATOR (name)
eh.resolve("MINER$")          # computer whose dNSHostName was changed: name "ADMINISTRATOR", matched_on "samaccountname"
eh.resolve("rhall@phantomcorp.io")   # an email: RHADMIN@PHANTOMCORP.ONMICROSOFT.COM, matched_on "email"
eh.resolve("nobody")          # []
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.resolve("")                # ValueError: identifier must be 1 to 256 characters
eh.resolve("jdoe", kind="ou") # ValueError: kind must be one of user, computer, group, azuser, azgroup, azdevice
eh.resolve("srv01:445")       # ValueError: invalid account or computer name: 'srv01:445'
eh.resolve("CORP\\")          # ValueError: DOMAIN\name needs both parts: 'CORP\\'
```

A `ValueError` is also raised when no collected domain has that NetBIOS name. Old collectors do not collect it, and
the sample has none:
```python
eh.resolve("PHANTOM\\scott")  # ValueError: unknown NetBIOS domain PHANTOM: not collected, or collected without
                              # netbios (old collector); use name@domain.fqdn
```

A `BloodHoundError` is raised when the API fails. Its `.status` is the HTTP status, or 0 for a timeout or a closed
connection:
```python
# BloodHoundError: POST /api/v2/graphs/cypher -> HTTP 401: {"http_status":401, ... "unable to ..."}
```

## footprint

`footprint` finds every object whose text mentions an identity, for example the workstation `comp-jdoe-164`, the
admin account `adm-jdoe`, or a service account with `owner:jdoe` in its description. It searches AD and Entra
objects.

The fields searched are the name, the samaccountname, the userprincipalname, the email and the description. In
names, emails and UPNs, only the part before the domain is searched (before the `@`, or the host part of a computer
name), so that `tom` does not match every `X@PHANTOM.CORP`. The `displayname` is not searched, because a login that
is also a first name would match every person with that first name.

**Input**: `footprint(identifier, kind=None, strict=False, limit=200)`

| Parameter | What it is |
|---|---|
| `identifier` | any form that `resolve` accepts, reduced to the bare name (`CORP\jdoe@x` becomes `jdoe`), with 3 to 256 characters. A full computer name (`srv01.corp.local`) is searched as it is |
| `kind` | `user`, `computer`, `group`, `azuser`, `azgroup`, `azdevice`, or None to search all of them |
| `strict` | with True the `partial` matches are left out |
| `limit` | the maximum number of objects per kind |

**Output**: a list of objects, with the best match first, then AD before Entra, then by name. The list is empty (`[]`)
when nothing matches. The objects have the same fields as in `resolve` (without `matched_on`), plus these ones:

| Field | What it contains |
|---|---|
| `match_type` | the best match, which is `exact` when the value is the term, `word` when the term is on its own (`comp-jdoe-456`, `owner:jdoe`), and `partial` when it is glued to other letters or digits (`jdoe45`) |
| `matches` | every field that mentions the term, the best first, as `[{field, value, type}]` |

**Example**

```python
eh.footprint("fabian")
[
  {
    "name": "FABIAN@PHANTOM.CORP", "objectid": "S-1-5-21-...-2191", "kind": "user", "domain": "PHANTOM.CORP",
    "tier_zero": True, "properties": {...},
    "match_type": "exact",
    "matches": [{"field": "name", "value": "FABIAN@PHANTOM.CORP", "type": "exact"},
                {"field": "samaccountname", "value": "Fabian", "type": "exact"}]
  },
  {
    "name": "T1_FABIAN@PHANTOM.CORP", "objectid": "S-1-5-21-...-2147", "kind": "user", "domain": "PHANTOM.CORP",
    "tier_zero": False, "properties": {...},
    "match_type": "word",
    "matches": [{"field": "name", "value": "T1_FABIAN@PHANTOM.CORP", "type": "word"},
                {"field": "samaccountname", "value": "t1_fabian", "type": "word"}]
  }
]
```

Other cases:
```python
eh.footprint("tom")               # TOM@GHOST.CORP (exact) and 7 partial: ALL PHANTOM USERS@PHANTOMCORP,
                                  # 097EF6C2-CUSTOMERLOCKBOXACCESSAPPROVER@... (the term inside a word)
eh.footprint("tom", strict=True)  # TOM@GHOST.CORP only
eh.footprint("nobody")            # []
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.footprint("CORP\\jd")          # ValueError: the name part of 'CORP\\jd' ('jd') must be 3 to 256 characters
eh.footprint("a/b")               # ValueError: invalid term: 'a/b'
eh.footprint("jdoe", kind="ou")   # ValueError: kind must be one of user, computer, group, azuser, azgroup, azdevice
```

When the API fails, a `BloodHoundError` is raised, as for `resolve`.

## identities

`identities` finds the other accounts of the same person, in every AD domain and in Entra, and says how sure each link
is. It starts with `footprint` on the login of the account and on the part before the `@` of its emails (only on
users and Entra users, with `strict=True`). Then it runs one Cypher query per kind of account on its full display
name, in both directions (the other display name contains it, or is contained in it). Finally it runs one Cypher query
to find the AD or Entra twins of everything it found.

**Input**: `identities(obj)`

| Parameter | What it is |
|---|---|
| `obj` | a `user` or `azuser` object returned by `resolve`. If it has no `properties`, they are read from BloodHound first |

To start from a name, run it on each account that `resolve` finds, because a login can belong to two people in two
forests:
```python
for obj in eh.resolve("jdoe"):
    if obj["kind"] in ("user", "azuser"):
        eh.identities(obj)
```

**Output**: a list of the other accounts (`user`, `azuser`), the surest first, then AD before Entra, then by name. The
account itself is not in the list, which is empty (`[]`) when nothing is found.

| Field | What it contains |
|---|---|
| `name`, `objectid`, `kind`, `domain`, `tier_zero`, `properties` | the same as in `resolve` |
| `confidence` | `certain`, `high`, `medium` or `low`, from the surest to the least sure |
| `reason` | why the account is in the list, see below |
| `evidence` | what matched, which is the shared email, the matching name, or the account it is synced with |
| `collected` | `False` for the AD twin of an Entra account whose domain was never collected by BloodHound. Only its SID is known in that case, so `name`, `domain` and `tier_zero` are None. It is `True` otherwise |

| Confidence | Reason | What it means |
|---|---|---|
| `certain` | `synced` | the AD and Entra accounts are linked by BloodHound (Entra Connect). A twin is never surer than its account, so the twin of a `low` account is `low` |
| `high` | `same_email` | the same email or UPN as the account |
| `medium` | `same_login` | the same login in another domain (`JDOE@EMEA` for `JDOE@CORP`) |
| `medium` | `email_login` | a login equal to the part before the `@` of the account's email (`john.doe@corp.com` gives `JOHN.DOE@EMEA`) |
| `medium` | `same_displayname` | the same display name, with the words in any order (`DOE John` and `John DOE`), which can also be a homonym |
| `low` | `name_variant` | a login that contains the name as a whole word (`T1_FABIAN`, `adm-jdoe`), usually an admin or test account to check |
| `low` | `displayname_variant` | a display name that contains the full display name of the account as whole words (`DOE John(admin)` for `DOE John`), or the other way round (`DOE John` for `DOE John(admin)`) |

Some accounts are left out on purpose:
- the built-in accounts (RID 500, 501, 502 and 503), which have the same name in every domain;
- the accounts that only mention the name in their description (that is the job of `footprint`, and of `related` in
  `summary`);
- the variants of the part before the `@` of an email;
- the logins shorter than 3 characters, which are not searched (only their synced twin is found);
- the display names of one word or shorter than 5 characters, on either side, because a first name alone would match
  every namesake;
- the computers.

A display name written with a double space in AD is not found, because Cypher cannot normalize it.

**Example**

```python
stephen = eh.resolve("STEPHEN@PHANTOM.CORP")[0]
eh.identities(stephen)
[
  {
    "name": "STEPHEN@PHANTOMCORP.ONMICROSOFT.COM", "objectid": "5512B9ED-F80B-4BBE-9CF8-9C810544D533",
    "kind": "azuser", "domain": None, "tier_zero": True,
    "confidence": "certain", "reason": "synced", "evidence": "STEPHEN@PHANTOM.CORP", "collected": True,
    "properties": {...}
  }
]
```
Here the AD account is not Tier Zero, but its Entra twin is.

Other cases on the sample:
```python
eh.identities(fabian)        # T1_FABIAN@PHANTOM.CORP: low, name_variant
eh.identities(victimuserb)   # TARGETUSERB@WRAITH.CORP: medium, email_login (its email is targetuserb@wraith.com)
eh.identities(awong)         # Entra account synced from a domain never collected:
                             # {"name": None, "objectid": "S-1-5-21-3198226767-...-1107", "kind": "user", "domain": None,
                             #  "tier_zero": None, "confidence": "certain", "reason": "synced",
                             #  "evidence": "AWONG@PHANTOMCORP.ONMICROSOFT.COM", "collected": False, "properties": {}}
eh.identities(administrator) # []: a built-in account is never linked to the Administrator of another domain
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.identities(laptop)                              # ValueError: only user, azuser objects are supported
eh.identities({"kind": "user", "objectid": "x"})   # ValueError: invalid objectid: 'x'
```

When the API fails, a `BloodHoundError` is raised, as for `resolve`.

## path_to_tier0

`path_to_tier0` answers the question "can an attacker who holds this object reach Tier Zero by chaining attack
rights, and what is the shortest path?". The path of the object itself is kept apart from the path that every account
of the domain has (through Domain Users, Everyone...), because that second one is an issue of the domain and is
reported by the scanner. The function searches the object's own domain (or Entra tenant) first, then every domain.

**Input**: `path_to_tier0(obj, timeout=60)`

| Parameter | What it is |
|---|---|
| `obj` | a result of `resolve` of any kind (`kind` and `objectid` are used, and `tier_zero` and `properties` when they are there) |
| `timeout` | the number of seconds for each Cypher query (there are up to 4 queries) |

**Output**: a dict that always has the same 6 keys, which are None when they do not apply.

| Field | What it contains |
|---|---|
| `exists` | whether the object can reach Tier Zero through any path. It is True for a Tier Zero object, and None when it is not known because of an error |
| `scope` | where `path` goes, which is `same_domain` (the object's own domain or tenant) or `any_domain` (another one). It is None when `path` is None |
| `path` | the shortest path of the object itself (through no large default group), to its own domain first and otherwise to any domain. It is None if there is none |
| `default_group_path` | the shortest path when it goes through a large default group (Everyone, Authenticated Users, BUILTIN\Users, Domain Users, Domain Computers), with that group in `via`. Every account of the domain has this path, so it is an issue of the domain. It is None otherwise |
| `skipped` | set when nothing was searched, either `tier_zero` (the object is already Tier Zero) or `default_group` (the object is a large default group) |
| `error` | set when a query failed or timed out. What is not known stays None (`path`, and `exists` if the first query failed), so you never get a false "no path" |

In a playbook, you should test `path` and not `exists`. When a domain has a flaw that every account can use (Domain
Users → ADCSESC3 on the sample), `exists` is True for every account of that domain, and only `path` tells this
account apart.

A path is `{length, hops, text}`:
- `length` is the number of edges;
- `text` is the path on one readable line, `A -[MemberOf]-> B -[AdminTo]-> C (Tier Zero)`;
- `hops` lists `{name, objectid, kind, tier_zero, edge, last_seen}` from the object to the first Tier Zero object.
  `edge` is the right used to reach the next hop. `last_seen` is the last collection that saw that edge, for the
  collected edges (`HasSession`, `MemberOf`, ACLs), so an old date means an old session. It is None for the edges
  that BloodHound computes (`AdminTo`, `ADCSESC*`, `SyncedToEntraUser`...). Both are None on the last hop.

The dates are ISO 8601 to the second, in UTC, such as `2026-11-25T19:38:00Z`.

The function only follows the edges that BloodHound itself follows for attack paths, so `Enroll`, `GetChanges` alone
or `LocalToComputer` are not used. The list is read from BloodHound at each call (`is_traversable`, including the
OpenGraph extensions) when `/api/v2/extensions-edges` answers. That route needs the OpenGraph feature flag and the
`OpenGraphRead` permission, and when it does not answer the built-in list of the 109 kinds of BloodHound 9.10.1 is
used. There is no depth limit. `exists` is true as soon as any domain can be reached, so a path to another forest is
never hidden, but `path` prefers the object's own domain even when a path to another domain is shorter.

**Example**

```python
eh.path_to_tier0(eh.resolve("scott@phantom.corp")[0])
{
  "exists": True,
  "scope": "same_domain",
  "path": {"length": 2, "hops": [
    {"name": "SCOTT@PHANTOM.CORP", "objectid": "S-1-5-21-...-2143", "kind": "user", "tier_zero": False,
     "edge": "MemberOf", "last_seen": "2026-11-25T19:38:00Z"},
    {"name": "TIER2SUPPORT@PHANTOM.CORP", "objectid": "S-1-5-21-...-1138", "kind": "group", "tier_zero": False,
     "edge": "AdminTo", "last_seen": None},
    {"name": "DC01.PHANTOM.CORP", "objectid": "S-1-5-21-...-1000", "kind": "computer", "tier_zero": True,
     "edge": None, "last_seen": None}],
    "text": "SCOTT@PHANTOM.CORP -[MemberOf]-> TIER2SUPPORT@PHANTOM.CORP -[AdminTo]-> DC01.PHANTOM.CORP (Tier Zero)"},
  "default_group_path": {"length": 2, "via": "DOMAIN USERS@PHANTOM.CORP", "hops": [
    {"name": "SCOTT@PHANTOM.CORP", ..., "edge": "MemberOf", "last_seen": "2026-11-25T19:38:00Z"},
    {"name": "DOMAIN USERS@PHANTOM.CORP", ..., "edge": "ADCSESC3", "last_seen": None},
    {"name": "PHANTOM.CORP", "objectid": "S-1-5-21-...", "kind": "domain", "tier_zero": True, "edge": None, "last_seen": None}],
    "text": "SCOTT@PHANTOM.CORP -[MemberOf]-> DOMAIN USERS@PHANTOM.CORP -[ADCSESC3]-> PHANTOM.CORP (Tier Zero)"},
  "skipped": None,
  "error": None
}
```

Other cases on the sample:
```python
eh.path_to_tier0(t1_fabian)        # only the domain-wide path
{"exists": True, "scope": None, "path": None, "default_group_path": {"length": 2, "via": "DOMAIN USERS@PHANTOM.CORP", ...},
 "skipped": None, "error": None}
eh.path_to_tier0(jbk)              # hybrid: AD -> Entra
# path: JBK -[SyncedToEntraUser]-> JBK@PHANTOMCORP.ONMICROSOFT.COM -[AZHasRole]-> CLOUD APPLICATION ADMINISTRATOR
#       -[AZAddSecret]-> GLOBAL ADMINISTRATOR (T0)
eh.path_to_tier0(fileserver01)     # session of a Tier Zero account on the server
# path: FILESERVER01 -[HasSession, last_seen 2026-11-25T19:38:00Z]-> ADMINISTRATOR@PHANTOM.CORP (T0)
eh.path_to_tier0(victimuserb)      # no path
{"exists": False, "scope": None, "path": None, "default_group_path": None, "skipped": None, "error": None}
eh.path_to_tier0(alice)            # already Tier Zero
{"exists": True, "scope": None, "path": None, "default_group_path": None, "skipped": "tier_zero", "error": None}
eh.path_to_tier0(domain_users)     # a large default group: only its domain-wide path
{"exists": True, "scope": None, "path": None, "default_group_path": {...}, "skipped": "default_group", "error": None}
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.path_to_tier0({"kind": "ou", "objectid": "S-1-5-21-1-1"})   # ValueError: only user, computer, group, azuser, azgroup, azdevice objects are supported
eh.path_to_tier0({"kind": "user", "objectid": "x"})            # ValueError: invalid objectid: 'x'
```

A query that fails or times out does not raise. The error is in `error`, and what is already known is kept:
```python
{"exists": True, "scope": None, "path": None, "default_group_path": {...}, "skipped": None,
 "error": "POST /api/v2/graphs/cypher -> HTTP 0: timeout"}      # the domain-wide path was found, the object's path timed out
```

## relations

`relations` returns the objects linked to one object, such as the computers where the account has sessions, where it
is admin, its groups, who can take it over, what it can take over, or its AD or Entra twin.

**Input**: `relations(obj, names=None, limit=500)`

| Parameter | What it is |
|---|---|
| `obj` | a result of `resolve` of kind `user`, `computer`, `group` or `azuser` (`kind` and `objectid` are used, and `tier_zero` and `properties` when they are there) |
| `names` | one relation or a list of relations, or None for the default ones of the kind |
| `limit` | the maximum number of items per relation |

| Kind | Default relations | Relations on request |
|---|---|---|
| user | `sessions`, `admin_rights`, `memberships`, `controllers`, `controllables`, `synced` | `rdp_rights`, `ps_remote_rights`, `dcom_rights`, `sql_admin_rights`, `constrained_delegation` |
| computer | `sessions`, `admin_users`, `memberships`, `controllers` | `controllables`, `rdp_users`, `ps_remote_users`, `dcom_users`, `sql_admins`, `admin_rights`, `rdp_rights`, `ps_remote_rights`, `dcom_rights`, `constrained_users`, `constrained_delegation` |
| group | `members`, `admin_rights`, `controllers` | `controllables`, `memberships`, `sessions`, `rdp_rights`, `ps_remote_rights`, `dcom_rights` |
| azuser | `synced` | |

**Output**: `{relation: {...}}`, with the relations in the order you asked for them, all fetched in parallel. Each
relation always has the same keys, which are None when they do not apply:

| Field | What it contains |
|---|---|
| `count` | the number of items, before `limit`. It is None when the relation was not read (`skipped`, `error`) |
| `truncated` | True when there are more items than `limit`, in which case only the first `limit` items are in `items` |
| `tier_zero_holders` | for `controllers` only, the number of Tier Zero principals that hold a right on the object (Domain Admins, DCs...). They are counted and not listed, because they control everything by design |
| `default_group_targets` | for `controllables` only, the number of targets reached only through a large default group. They are counted and not listed, because every account of the domain has them |
| `items` | the objects, see below |
| `skipped` | `tier_zero` when the `controllables` of a Tier Zero object were not read, because such an object controls the whole domain |
| `error` | set when that relation failed, and the other relations are still returned |

The large default groups are the groups that everyone is in, which are Everyone (`S-1-1-0`), Authenticated Users
(`S-1-5-11`), BUILTIN\Users (`S-1-5-32-545`), Domain Users (RID 513) and Domain Computers (RID 515). A right held by
one of them belongs to everyone, and not to one account.

| Relation | Items | Order |
|---|---|---|
| list relations (`sessions`, `admin_rights`, `memberships`, `members`, `rdp_rights`...) | `{name, objectid, kind, tier_zero}` | Tier Zero first, then kind, then name |
| `controllers`, who holds a right (ACL) on the object | the same, plus `default_group` (True for a large default group) and `rights` | large default groups first, since "Everyone can write this account" is the worst case, then name |
| `controllables`, what the object can take over, directly or through its groups | the same, plus `rights` and `via` (who holds the right, the object or one of its groups) | Tier Zero first, then kind, then name |
| `synced`, the AD or Entra twin (Entra Connect) | the same, plus `collected`, which is False when the AD domain was never collected (the name is then None and only the SID is known) | name |

For `controllers` and `controllables`, `count` is the number of items after these rules, and not the count given by
BloodHound. When a relation is `truncated`, the order applies to the items that were fetched, and BloodHound decides
which ones come first.

**Example**

```python
eh.relations(eh.resolve("t1_fabian@phantom.corp")[0])
{
  "sessions": {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None},
  "admin_rights": {"count": 4, "truncated": False, "items": [
    {"name": "ADMINSERVER01.PHANTOM.CORP", "objectid": "S-1-5-21-...-2190", "kind": "computer", "tier_zero": False},
    {"name": "DF-WIN10-DEV01.PHANTOM.CORP", "objectid": "S-1-5-21-...-2124", "kind": "computer", "tier_zero": False},
    ...], "skipped": None, "error": None},
  "memberships": {"count": 6, "truncated": False, "items": [
    {"name": "AUTHENTICATED USERS@PHANTOM.CORP", "objectid": "PHANTOM.CORP-S-1-5-11", "kind": "group", "tier_zero": False},
    ...], "skipped": None, "error": None},
  "controllers": {"count": 1, "truncated": False, "tier_zero_holders": 3, "items": [
    {"name": "EVERYONE@PHANTOM.CORP", "objectid": "PHANTOM.CORP-S-1-1-0", "kind": "group", "tier_zero": False,
     "default_group": True, "rights": ["GenericWrite"]}], "skipped": None, "error": None},
  "controllables": {"count": 2, "truncated": False, "default_group_targets": 34, "items": [
    {"name": "RODC01.PHANTOM.CORP", "objectid": "S-1-5-21-...-2150", "kind": "computer", "tier_zero": False,
     "rights": ["WriteAccountRestrictions"], "via": ["T1_FABIAN@PHANTOM.CORP"]},
    {"name": "SERVER02.PHANTOM.CORP", "objectid": "S-1-5-21-...-2149", "kind": "computer", "tier_zero": False,
     "rights": ["Owns", "WriteAccountRestrictions"], "via": ["T1_FABIAN@PHANTOM.CORP"]}], "skipped": None, "error": None},
  "synced": {"count": 0, "truncated": False, "items": [], "skipped": None, "error": None}
}
```

Other cases on the sample:
```python
eh.relations(charlie, "controllables")         # Tier Zero object: not read
{"controllables": {"count": None, "truncated": False, "default_group_targets": None, "items": [],
                   "skipped": "tier_zero", "error": None}}
eh.relations(certext, "controllables")         # controls a Tier Zero object, listed first
{"controllables": {"count": 39, "truncated": False, "default_group_targets": 34, "items": [
  {"name": "DC02.PHANTOM.CORP", "kind": "computer", "tier_zero": True, "rights": ["GenericAll"],
   "via": ["ACCOUNT OPERATORS@PHANTOM.CORP"], ...}, ...], "skipped": None, "error": None}}
eh.relations(stephen_entra)                    # Entra user: its AD twin
{"synced": {"count": 1, "truncated": False, "items": [
  {"name": "STEPHEN@PHANTOM.CORP", "objectid": "S-1-5-21-...-2203", "kind": "user", "tier_zero": False,
   "collected": True}], "skipped": None, "error": None}}
eh.relations(awong_entra)                      # synced from an AD domain BloodHound never collected
{"synced": {"count": 1, "truncated": False, "items": [
  {"name": None, "objectid": "S-1-5-21-3198226767-...-1107", "kind": "user", "tier_zero": None,
   "collected": False}], "skipped": None, "error": None}}
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.relations(an_azgroup)                       # ValueError: only user, computer, group, azuser objects are supported
eh.relations(scott, "members")                 # ValueError: unknown user relation members, valid: sessions, admin_rights,
                                               #   controllables, controllers, memberships, rdp_rights, ..., synced
```

A relation that fails does not raise. The error is in its `error`, and the other relations are still there:
```python
{"controllers": {"count": None, "truncated": False, "tier_zero_holders": None, "items": [], "skipped": None,
                 "error": "GET /api/v2/users/S-1-5-21-...-1105/controllers -> HTTP 500: ..."}, "sessions": {...}}
```

## summary

`summary` gives the card that a playbook reads on an alert, to know whether an object is dangerous and what is linked
to it. It works on one AD or Entra object and runs everything in parallel: `path_to_tier0`, the default `relations`
(with lists of up to `limit` items), `identities` and `footprint` (for accounts only), the objects that share the
email of the account, and the date of the data.

**Input**: `summary(obj, identities=True, timeout=60, limit=500)`

| Parameter | What it is |
|---|---|
| `obj` | a result of `resolve` of any kind. Since `resolve` can return several objects for one name, the caller picks which one to use |
| `identities` | with False, `identities` is skipped, which is the slowest part |
| `timeout` | the number of seconds for each Cypher query of `path_to_tier0` |
| `limit` | the maximum number of items per relation list (`CARD_LIMIT`), and `count` and `truncated` tell you about the rest |

**Output**: a dict that always has the same keys. None means that a part was not searched or that it failed (see
`errors`), and `[]` means that it was searched and nothing was found.

| Field | What it contains |
|---|---|
| `name`, `objectid`, `kind`, `domain`, `tier_zero` | the object |
| `path_to_tier0` | `{exists, scope, length, text, hops, default_group_via, skipped, error}`, taken from `path_to_tier0`. `length`, `text` and `hops` are those of the object's `path` (None when there is none). The hops are short, `{name, kind, tier_zero, edge}`, with `edge` None on the last one, and the objectid and last_seen are only in `path_to_tier0()`. `default_group_via` is the `via` of `default_group_path` |
| `relations` | the output of `relations(obj, limit=limit)` for the default relations of the kind, which is `{count, truncated, items, skipped, error}` and its counter for each relation (see `relations`). `count` is the size of the whole list and `items` holds the first `limit` items, with Tier Zero first. The `controllables` are the exact ones, after the rules. It is None for a kind without relations (`azgroup`, `azdevice`) |
| `risk_flags` | flags taken from the properties of the object, without any query (see below) |
| `identities` | the items of `identities()` without `properties`, which are `{name, objectid, kind, domain, tier_zero, confidence, reason, evidence, collected}`. It is None for an object that is not an account, or with `identities=False` |
| `related` | None for an object that is not an account and for the built-in accounts (RID 500 to 503). Otherwise it holds what `footprint` finds on the login, plus the objects with the email of the account, minus the object and its identities, each with a `confidence` (see below) |
| `data_as_of` | the end of the last BloodHound analysis (`/api/v2/datapipe/status`) |
| `errors` | `{part: message}` for each part that failed (`path`, `relations`, `identities`, `related`, `related_links`, `same_email`, `data_as_of`), or `{}` when none failed. The other parts are still there. A failed relation is in its own `error`, and not here |

The SOAR integrations show the first 20 items of each list and tell you how to see the rest. In XSOAR it is in the
context and with an `!eyehound-relations` command, and in Splunk SOAR the rest is folded in the view, as explained in
their READMEs. A list is only cut by `limit` for big objects. On a large AD the memberships have a median of 8 and a
p90 of 115, and the members of a group have a median of 2, up to 173,073 for Domain Users.

The `risk_flags` are `admincount`, `hasspn`, `dontreqpreauth`, `passwordnotreqd`, `pwdneverexpires`,
`unconstraineddelegation` and `trustedtoauth` when they are true, `sidhistory` when it is not empty, and for computers
`no_laps` (`haslaps` is false and the computer is not a DC) and `name_mismatch`. `name_mismatch` means that the host
part of the name differs from the `samaccountname`, which matters because the name comes from the `dNSHostName` and
can be spoofed. A name cut at 15 characters is not counted as a mismatch. Some flags are left out because they are
normal: `hasspn` on krbtgt, `unconstraineddelegation` on DCs, and `admincount` on Tier Zero objects (it is only worth
knowing on an object that is not admin any more, which means a former admin). Entra objects have no flags.

The `related` items are `{name, objectid, kind, tier_zero, confidence, links, match}`, where `match` is the match that
gave the confidence, in the `{field, value, type}` format of `footprint` (`type` can also be `local_part`, see below).
They are typically the workstations of the account (`LT15-JDOE-DSY`), the service accounts that name the person in
their description (`Resp: JDOE - service account`), or groups. The text match is checked against the graph, with the
`admin_rights` and `sessions` already fetched for `relations`, plus one Cypher query for the rights that the account
or its groups hold on these objects only. `links` says which links were found (`admin`, `session`, `controls`):

| Confidence | When |
|---|---|
| `certain` | the account is admin of the object |
| `high` | the account has a session on the object or holds a right on it (`controls`), or the object has exactly the same email as the account |
| `medium` | no link was found, but there is an `exact` or `word` text match on the name, samaccountname or description. It is also used when the email of the object has the same part before the `@` as the email of the account, in another domain (`match_type: local_part`) |
| `low` | no link was found, and there is only a `partial` text match on the name, samaccountname or description |

A login found inside an email or a UPN (`toto.abcdef@...` for `abc`) does not count as a match. Such an object is
only kept when its name or description also matches, or when the graph links it to the account. When an object is
found in several ways, the best level wins.

**Example** (this one is illustrative and only shows the shape, it is not an output of the sample)

```python
eh.summary(eh.resolve("jdoe@corp.local")[0])
{
  "name": "JDOE@CORP.LOCAL", "objectid": "S-1-5-21-...-1105", "kind": "user", "domain": "CORP.LOCAL", "tier_zero": False,
  "path_to_tier0": {"exists": True, "scope": "same_domain", "length": 2,
                    "text": "JDOE@CORP.LOCAL -[MemberOf]-> TIER2SUPPORT@CORP.LOCAL -[AdminTo]-> DC01.CORP.LOCAL (Tier Zero)",
                    "hops": [{"name": "JDOE@CORP.LOCAL", "kind": "user", "tier_zero": False, "edge": "MemberOf"},
                             {"name": "TIER2SUPPORT@CORP.LOCAL", "kind": "group", "tier_zero": False, "edge": "AdminTo"},
                             {"name": "DC01.CORP.LOCAL", "kind": "computer", "tier_zero": True, "edge": None}],
                    "default_group_via": "DOMAIN USERS@CORP.LOCAL", "skipped": None, "error": None},
  "relations": {
    "sessions": {"count": 1, "truncated": False, "skipped": None, "error": None,
                 "items": [{"name": "LT15-JDOE-DSY.CORP.LOCAL", "objectid": "S-1-5-21-...-3001", "kind": "computer",
                            "tier_zero": False}]},
    "admin_rights": {...},
    "memberships": {"count": 512, "truncated": True, "skipped": None, "error": None,
                    "items": [{"name": "TIER2SUPPORT@CORP.LOCAL", ...}, ...]},          # 500 items
    "controllers": {"count": 1, "truncated": False, "skipped": None, "error": None, "tier_zero_holders": 6,
                    "items": [{"name": "ACCOUNT OPERATORS@CORP.LOCAL", ..., "rights": ["GenericAll"],
                               "default_group": False}]},
    "controllables": {"count": 0, "truncated": False, "skipped": None, "error": None, "default_group_targets": 33,
                      "items": []},
    "synced": {"count": 0, "truncated": False, "skipped": None, "error": None, "items": []}},
  "risk_flags": ["hasspn"],
  "identities": [
    {"name": "JDOE@EMEA.CORP.LOCAL", "objectid": "S-1-5-21-...-2201", "kind": "user", "domain": "EMEA.CORP.LOCAL",
     "tier_zero": False, "confidence": "medium", "reason": "same_displayname", "evidence": "John Doe", "collected": True},
    {"name": "ADM-JDOE@CORP.LOCAL", "objectid": "S-1-5-21-...-1500", "kind": "user", "domain": "CORP.LOCAL",
     "tier_zero": False, "confidence": "low", "reason": "name_variant", "evidence": "ADM-JDOE@CORP.LOCAL",
     "collected": True}],
  "related": [
    {"name": "LT15-JDOE-DSY.CORP.LOCAL", "objectid": "S-1-5-21-...-3001", "kind": "computer", "tier_zero": False,
     "confidence": "certain", "links": ["admin", "session"],
     "match": {"field": "name", "value": "LT15-JDOE-DSY.CORP.LOCAL", "type": "word"}},
    {"name": "SVC_BACKUP@CORP.LOCAL", "objectid": "S-1-5-21-...-1700", "kind": "user", "tier_zero": False,
     "confidence": "medium", "links": [],
     "match": {"field": "description", "value": "Resp: JDOE - backup service account", "type": "word"}}],
  "data_as_of": "2026-11-23T05:33:00Z",
  "errors": {}
}
```

Other cases on the sample:
```python
eh.summary(fileserver01)           # a computer: no identities, no related
{..., "identities": None, "related": None, "errors": {}}
eh.summary(alice)                  # Tier Zero
{..., "path_to_tier0": {"exists": True, "scope": None, "length": None, "text": None, "hops": None,
                        "default_group_via": None, "skipped": "tier_zero", "error": None}, ...}
```

**Errors**

A wrong input raises a `ValueError`, and nothing is sent to BloodHound:
```python
eh.summary({"kind": "ou", "objectid": "S-1-5-21-1-1"})   # ValueError: only user, computer, group, azuser, azgroup, azdevice objects are supported
```

A part that fails does not raise. The error is in `errors`, and the other parts are still there:
```python
{..., "relations": {"sessions": {"count": None, "truncated": False, "items": [], "skipped": None,
                                 "error": "GET /api/v2/users/S-1-5-21-...-1105/sessions -> HTTP 500: ..."}, ...}, ...}
```

On a big multi-forest instance (BloodHound CE 9.3), a card takes about 3.4 seconds for an account, where `identities`
and `footprint` are the slow parts, and under 0.5 seconds for a computer or a group. It can take up to about 9 seconds
for a group with more than 100,000 members, because BloodHound builds the whole member list at every call.

## Compatibility

The minimum version is **BloodHound CE 8.3** (2025-10-30) with the Tier Management Engine turned on, and the
recommended version is **8.9 or later** (2026-03-23), where the engine is always on. 8.3 is the first version where
Tier Zero reaches every function, and nothing older is supported.

Each version was tested by rebuilding it from scratch with the SpecterOps sample, then running the scanner's
`validate --live` and every function on 18 fixed objects, compared field by field with 9.10.1. Versions 8.3.1, 8.9.1,
9.0.2, 9.3.0 and 9.10.1 give the same results, apart from the differences in BloodHound's own analysis (8.3 to 9.3
tag `EXCHANGE-ADMIN` and `TARGET@...ONMICROSOFT.COM` as Tier Zero and 9.10.1 does not, and paths of the same length
may differ). 9.11.0 was checked later on a GOAD lab, with the scanner's `validate --live` and `scan` and the live
checks of every function. Older versions are not supported for these reasons:
- in 8.0 to 8.2, the Tier Management Engine is an Early Access feature that is off by default. When it is off there
  is no `Tag_Tier_Zero` label (Tier Zero is only in the `system_tags` property), so the Tier Zero rules of the scanner
  are skipped. Even when it is turned on, the relations routes send `{objectID, name, label}` without `kinds`, so
  `tier_zero` is false on every item of the relations (Domain Admins would be listed among the controllers of a
  computer instead of being counted apart);
- 7.x and older have the same problem, and 5.4 also loses the names of the `synced` items (so identities fall back to
  "same login").

An instance upgraded from a version older than 8.3 keeps the engine off until 8.9. To fix it, turn on "Tier
Management Engine" (in Administration, Early Access features) and run the analysis again. We checked it on 8.0, where
the label appears after the analysis.

| Feature | Needs |
|---|---|
| API signing, Cypher endpoint, entity routes (list and graph mode) | 5.0 |
| Node properties in Cypher results (`include_properties`), used by resolve and footprint | 5.4 (hard minimum) |
| AD <-> Entra links (`SyncedToEntraUser` / `SyncedToADUser`), used by the `synced` relation and the twins of identities | 5.13 |
| `tier_zero` on the items of relations (`Tag_Tier_Zero` kind) | 8.3 with the Tier Management Engine on (on by default for new installs since 8.3, always on since 8.9); 8.0 to 8.2 send no `kinds` at all |
| Tier Zero rules of the scanner (`requires: Tag_Tier_Zero`) | the same as above (the rules are skipped, with the reason, when the label is missing) |
| Edge kinds read from BloodHound (`/api/v2/extensions-edges`) | 9.0 with the OpenGraph feature flag and the OpenGraphRead permission; otherwise the built-in list is used (the 109 kinds of 9.10.1, which include all those of 9.3) |

The rows below 8.3 come from the source code of BloodHound (git tags v5.0.0 to v9.10.1), and these versions are not
supported.

There is a known BloodHound issue: `controllers?type=graph` crashes BloodHound CE 9.10.1 (a nil pointer that stops the
API container) on an object without any inbound ACL or MemberOf edge (`NETWORK SERVICE`, `IUSR`...). `relations`
avoids it by asking for the list count first, and it skips the graph call when there is no controller.
