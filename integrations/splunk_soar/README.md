# EyeHound for Splunk SOAR

This app adds enrichment actions to your playbooks, based on BloodHound CE. It talks to BloodHound directly and only
reads from it. It ships `eyehound.py` as a module next to the connector, and since it only uses the standard library
there is nothing to install.

The app uses the classic app format (an app JSON and a `BaseConnector`). It has been tested on Splunk SOAR
(On-premises) 8.8, where apps run on Python 3.13. The app JSON declares SOAR 6.2 or later and Python 3.9 / 3.13.

## Install

1. **Create a BloodHound API key.** In BloodHound, create a user with the **Read-Only** role, log in as that user,
   then go to **Profile → API Key Management → Create Token**. Keep the token ID and the token key, because the key
   is only shown once.
2. **Get the app.** Download `dist/splunk_soar/eyehound.tgz` from this repo, or run `python3 build.py` to build it
   again.
3. **Install it.** In SOAR, go to **Apps → Install App** (top right) and pick `eyehound.tgz`. Install the file as it
   was built, because SOAR refuses a tarball made by hand with `Missing app directory detected`.

   ![The Install App dialog](docs/install-app.png)
4. **Configure a new asset.** Find EyeHound in the list of apps (it is in **Unconfigured Apps** right after the
   install) and click **Configure New Asset**. On the **Asset Info** tab, give it a name such as `bloodhound`, which
   is the name playbooks and Run Action will use to pick the asset. Then fill in the **Asset Settings** tab:

   | Setting | Value |
   |---|---|
   | BloodHound URL | `https://bloodhound.corp.local` (without `/api` at the end) |
   | API token ID / API token key | the ones from step 1 |
   | Verify the server certificate | turn it off only for a BloodHound with an internal CA (not secure) |
   | Timeout | 60 seconds by default, you can raise it on a large graph |

   BloodHound must be reachable from the SOAR host, so `curl https://bloodhound.corp.local/api/version` should answer
   there. If BloodHound is only reachable from an internal network, run the asset on an **automation broker** in that
   network. The proxy settings of SOAR (`HTTPS_PROXY` / `HTTP_PROXY`) are used when they are set. Then click
   **Save**.

   ![The Asset Settings tab of the asset](docs/asset-settings.png)
5. **Test it.** Click **Test Connectivity** at the bottom of the asset page. It calls `GET /api/v2/self` and should end
   with `Test Connectivity Passed`. A 401 or a 403 means that the token or the URL is wrong, and a timeout means that
   SOAR cannot reach BloodHound.

   ![Test Connectivity passed](docs/test-connectivity.png)
6. **Try it.** SOAR has no command line like the XSOAR war room, so an action always runs inside an event (a
   container). Create one in **Home → Sources → Events → + Event** with any name, open it, switch to the **Analyst**
   view and click **Run Action** (the lightning icon). Pick **get summary** and the asset, set `identifier` to `jdoe`,
   then click **Launch**. The result shows in the event, laid out like the entries of the XSOAR war room, with one
   card per object that contains the path to Tier Zero, the risk flags and tables for the relations, the other
   accounts and the related objects. The full JSON is under the result widget.

   ![Run Action with get summary on the asset](docs/run-action.png)

   ![The get summary result in the event](docs/get-summary.png)

## Update

Install the new `eyehound.tgz` the same way. It has the same app ID, so it replaces the app and keeps your assets and
their settings.

## Actions

Every action takes an `identifier`, which can be `jdoe`, `CORP\jdoe`, `jdoe@corp.local`, `SRV01`, `SRV01$`, an FQDN, a
UPN, an email, a SID or a GUID. A name can match several objects, for example the same login in two forests. In that
case `get summary`, `get identities`, `get path to tier zero` and `get relations` return one data item per object, up
to `max_objects` (10), and the message tells you how many were left out. You can use `kind` or a full name to narrow
the search.

| Action | What it returns | Library function |
|---|---|---|
| test connectivity | checks the URL and the API key | `health` |
| get summary | one card per object with the path to Tier Zero, the relations, the risk flags, the other accounts of the person and the related objects | `summary` |
| resolve identifier | the matching objects (`properties` adds the BloodHound properties) | `resolve` |
| get identities | for each matching account, the other accounts of the same person with a confidence level | `identities` |
| get footprint | the objects whose name, login, UPN, email or description mention it | `footprint` |
| get path to tier zero | the shortest attack path to Tier Zero, in the object's own domain first | `path_to_tier0` |
| get relations | the sessions, admin rights, memberships, controllers, controllables, synced twin... | `relations` |

Each data item contains the object (`name`, `objectid`, `kind`, `domain`, `tier_zero`) followed by the output of the
library function, without any change. The meaning of each field is explained in [FUNCTIONS.md](../../FUNCTIONS.md).
Every data path is declared in the app JSON, so the playbook editor lists them all. A list of strings ends with `.*`,
for example `action_result.data.*.risk_flags.*` or `action_result.data.*.relations.controllers.items.*.rights.*`.

Some useful data paths in a playbook:
- `action_result.data.*.path_to_tier0.text` gives the path on one line (get summary);
- `action_result.data.*.identities.*.name` gives the other accounts to look at;
- `action_result.data.*.related.*.name` with `action_result.data.*.related.*.confidence` gives the workstations and
  service accounts tied to the person (`certain` means the account is admin of it);
- `action_result.data.*.path.text` and `action_result.data.*.exists` come from get path to tier zero.

**Long lists.** Get summary holds up to 500 items per relation (the `limit` parameter), with the Tier Zero objects
first, and `action_result.data.*.relations.<relation>.count` always gives the size of the whole list. The view shows
the first 20 rows of each table and folds the rest under "N more", which you can click to open. When BloodHound has
more than the card holds, a line under the table tells you how to get all of them (get relations with that relation
and `limit` set to the count).

![A table of get summary with "24 more" open](docs/get-summary-more.png)

`action_result.summary` contains `objects` (the number of data items returned) and `more_objects` (the matches left
out because of `max_objects`), and also `with_path` for get path to tier zero. The identifier you gave is in
`action_result.parameter.identifier`.

## Errors

Bad input (an unknown kind, an unknown relation, an identifier too short for footprint) and BloodHound API errors make
the action fail, with the reason in its message. Finding nothing is not an error: the action succeeds with no data
item and a message such as `No BloodHound object found for jdoe`, so you should test `action_result.summary.objects`.
When a part of get summary fails, it is listed in `action_result.data.*.errors` and the other parts are still there.

## Development

`integrations/splunk_soar/eyehound_connector.py` is the connector, and `manifest.py` builds the app JSON (the actions,
the asset settings, and the data paths taken from the constants of the library). `eyehound_view.py` and
`views/eyehound.html` are the result view of every action, a Django template with cards, lines and tables.
`build.py` writes `dist/splunk_soar/eyehound.tgz`, which contains one `eyehound/` folder with the app JSON, the
connector, `eyehound.py` and the logo, and which is the same byte for byte for the same sources. The files of `dist/`
should never be edited by hand. `tests/test_splunk_soar.py` loads the built app with small `phantom` stubs, checks
that the JSON and the connector agree (one handler per action, and the parameters each one reads), and fails when
`dist/` is older than the sources.

To try a change on a real SOAR without the UI, you can use its REST API with an automation user. Create it in
**Administration → User Management → Users → + User** with the type Automation, add its IP in Allowed IPs, and copy
the `ph-auth-token` from its page. Then call `POST /rest/action_run` with `{"action": "get summary", "container_id":
<event id>, "name": "...", "targets": [{"assets": ["<asset name>"], "parameters": [{"identifier": "jdoe"}], "app_id":
<app id>}]}`. The `app_id` is required, and it is the `app` field of `GET /rest/asset/<id>`. You get the data with
`GET /rest/app_run?_filter_action_run=<id>&include_expensive`. Never commit the token.
