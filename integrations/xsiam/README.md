# EyeHound for Cortex XSIAM / XSOAR

This integration adds enrichment commands to your playbooks, based on BloodHound CE. It talks to BloodHound directly
and only reads from it. Since it embeds `eyehound.py`, it runs on the default Python image and there is nothing to
install.

The same file is meant for XSOAR 6.10+, XSOAR 8 and XSIAM, and it has been tested on XSOAR.

## Install

1. **Create a BloodHound API key.** In BloodHound, create a user with the **Read-Only** role, log in as that user,
   then go to **Profile → API Key Management → Create Token**. Keep the token ID and the token key, because the key
   is only shown once.
2. **Get the integration file.** Download `dist/xsiam/integration-EyeHound.yml` from this repo, or run
   `python3 build.py` to build it again.
3. **Upload it.** On the integrations page, click **Upload Integration** and pick the YAML file. The page is in a
   different place depending on your product:
   - XSOAR 6: Settings → Integrations → Servers & Services
   - XSOAR 8: Settings & Info → Settings → Integrations → Instances
   - XSIAM: Settings → Configurations → Data Collection → Automation & Feed Integrations
4. **Add an instance.** Search for EyeHound, click **Add instance** and fill in the settings:

   | Parameter | Value |
   |---|---|
   | BloodHound URL | `https://bloodhound.corp.local` (without `/api` at the end) |
   | Token ID / Token key | the ones from step 1 |
   | Timeout (seconds) | 60 by default, you can raise it on a large graph |
   | Trust any certificate | for a BloodHound with an internal CA (not secure) |
   | Use system proxy settings | if the engine reaches BloodHound through a proxy |
   | Run on | an engine that can reach BloodHound, since it is usually internal |

5. **Test it.** The Test button calls `GET /api/v2/self`. A 401 or a 403 means that the token or the URL is wrong.
6. **Try it** in the war room with `!eyehound-summary identifier=jdoe`.

![The EyeHound integration with its commands and one instance (Settings, Integrations, Instances)](docs/instance.png)

## Update

Upload the new YAML file the same way. It has the same ID, so it replaces the integration and keeps your instances
and their settings. Do not edit the code in the platform editor, because the next upload would overwrite it.

## Commands

Every command takes an `identifier`, which can be `jdoe`, `CORP\jdoe`, `jdoe@corp.local`, `SRV01`, `SRV01$`, an FQDN,
a UPN, an email, a SID or a GUID. A name can match several objects, for example the same login in two forests. In
that case `summary`, `path-to-tier0` and `relations` return one result per object, up to `max_objects` (10), and tell
you how many were left out. You can use `kind` or a full name to narrow the search.

| Command | What it returns | Context |
|---|---|---|
| `!eyehound-summary identifier=jdoe` | one card per object with the path to Tier Zero, the relations, the risk flags, the other accounts of the person and the related objects | `EyeHound.Summary` |
| `!eyehound-resolve identifier=jdoe` | the matching objects (`properties=true` adds the BloodHound properties) | `EyeHound.Object` |
| `!eyehound-identities identifier=jdoe` | for each matching account, the other accounts of the same person with a confidence level | `EyeHound.Identities` |
| `!eyehound-footprint identifier=jdoe` | the objects whose name, login, UPN, email or description mention it | `EyeHound.Footprint` |
| `!eyehound-path-to-tier0 identifier=jdoe` | the shortest attack path to Tier Zero, in the object's own domain first | `EyeHound.Path` |
| `!eyehound-relations identifier=SRV01 kind=computer` | the sessions, admin rights, memberships, controllers... | `EyeHound.Relations` |

The meaning of each field is explained in [FUNCTIONS.md](../../FUNCTIONS.md). The context is the output of the
library function, without the `properties` unless you ask for them.

The incident context merges the results of every command. `EyeHound.Identities` and `EyeHound.Footprint` add an
`identifier` field, which is the value given to the command as it was typed, and they are keyed on `identifier` and
`objectid`, so two searches never overwrite each other. `EyeHound.Identities` has one entry per account searched,
with the other accounts of the person in `identities`. For example, in a playbook,
`${EyeHound.Identities(val.name == "JDOE@CORP.LOCAL").identities.name}` gives the other accounts of that account, and
`${EyeHound.Identities(val.identifier == "jdoe").identities(val.confidence == "certain").name}` gives only the ones
that are certain.

Some useful fields of the summary in a playbook are `EyeHound.Summary.path_to_tier0.text`, which gives the path on one
line, `EyeHound.Summary.identities.name`, which gives the other accounts to look at, and `EyeHound.Summary.related`,
which gives the workstations and service accounts tied to the person (`confidence: certain` means the account is admin
of it).

**Long lists.** The card holds up to 500 items per relation (the `limit` argument of `!eyehound-summary`), with the
Tier Zero objects first. The war room shows the first 20 of each list and the empty relations on one line. Under a
list that was cut, a line tells you where to find the rest. It is in the context
(`EyeHound.Summary.relations.memberships.items`), and when BloodHound has more than the card holds, the line also gives
the command that lists all of them (`!eyehound-relations identifier=<objectid> relations=memberships
limit=<count>`, offered up to 5,000 items; above that, look in BloodHound). The `count` is always the size of the
whole list, for example `EyeHound.Summary.relations.memberships.count`.

## Errors

Bad input (an unknown kind, an unknown relation) and BloodHound API errors come back as error entries with the reason.
When a part of `summary` fails, it is listed in `EyeHound.Summary.errors` and the other parts are still there.

## Development

`integrations/xsiam/wrapper.py` contains the code of the integration and `EyeHound.yml` its parameters and commands.
`build.py` pastes `eyehound.py` into the wrapper and writes `dist/xsiam/integration-EyeHound.py` and the unified
`dist/xsiam/integration-EyeHound.yml`. The files of `dist/` should never be edited by hand. `tests/test_xsiam.py`
runs the built file with small `demisto` / `CommonServerPython` stubs, and fails when `dist/` is older than
`eyehound.py`.
