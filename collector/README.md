# EyeHound collector

The collector collects your Active Directory with SharpHound CE and loads the result into BloodHound CE. It works on
its own, as a single Python file that only uses the standard library, so you do not need the EyeHound library or the
scanner to use it.

Each run goes through these steps:

1. It moves the zips of the last run to `output\history\`.
2. It runs SharpHound once with `SharpHound.exe -c All --recursedomains`. SharpHound collects the domain of the
   account that runs it, then every domain it can reach through the trusts, all in one zip. When a domain cannot be
   reached, SharpHound skips it and writes the reason in `sharphound.log`. The collector's log lists the domains that
   are in the zip and the trusted domains that are not.
3. It purges the **AD data only** from BloodHound, and waits for BloodHound to finish the purge. The Entra and
   OpenGraph data stay, and so do your Tier Zero tags. With `"purge": false` this step is skipped and the new data is
   uploaded on top of what BloodHound already holds.
4. It uploads the zip, then waits for the ingestion and the analysis to finish.

If SharpHound produced nothing, BloodHound is not touched.

## Install

You need a Windows host with Python 3.9 or later, and a folder like this one:

```
collector\
  collect.py
  collector.json      (from collector.example.json)
  SharpHound.exe      (SharpHound CE, matching your BloodHound version)
```

On the BloodHound side, you need:
- the API token of a user with the **Administrator** role, because it is the only role allowed to clear data
  (`db:Wipe`). With `"purge": false`, the **Upload-Only** role is enough. Use a dedicated user, and keep its token on
  the collector host only;
- for the purge, the "Clear Graph Data" feature flag turned on. It is on by default in BloodHound CE, and when it is
  off BloodHound refuses the purge with "deleting graph data is currently disabled".

The smallest `collector.json` looks like this:

```json
{"bloodhound_url": "https://bloodhound.corp.local", "token_id": "<token id>", "token_key": "<token key>"}
```

SharpHound runs with the account that runs the collector (the account of the scheduled task), without any other
domain credentials. The host does not have to be joined to the domain, since what SharpHound needs is a domain
account and access to the DCs and computers (LDAP, SMB, RPC). But a scheduled task can only run as a domain account
on a joined host, so on a host that is not joined you have to start the collector yourself from
`runas /netonly /user:CORP\account cmd`, and add `"sharphound_args": ["--domain", "corp.local"]` because SharpHound
cannot guess the domain there. `collector.example.json` lists every setting with its default value, and
`collector.full.example.json` shows them all filled in.

Since the file holds the API token, only the collector's account and the admins should be able to read it. You can
also give the token in environment variables (`BH_TOKEN_ID` and `BH_TOKEN_KEY`), which take precedence over the file.

You can check the setup first, then start a run:

```
python collect.py --check     checks TLS, the token, the Administrator role, the AD source kind, that SharpHound is
                              found and that the output folder can be written; it changes nothing
python collect.py             starts a run
```

To run it regularly, create a task in the Windows Task Scheduler with the account that collects. Once a week is a good
start. The timeouts are off by default, so keep the option "If the task is already running: Do not start a new
instance" (the default), otherwise a run that hangs could be started a second time by the next one.

## Settings (`collector.json`)

Every key is optional except `bloodhound_url` and the token. A key you leave out takes its default value. An unknown
key stops the collector, so that a typo is not silently ignored.

| Key | Expects | Default | What it does |
|---|---|---|---|
| `bloodhound_url` | text, `https://host[:port]` | **required** | the BloodHound to load the data into |
| `token_id` | text, the ID of the API token | none | the API token, with `token_key`. Required unless the environment variables below are set |
| `token_key` | text, the key of the API token | none | see `token_id` |
| `token_id_env` | text, a variable name | `BH_TOKEN_ID` | the environment variable read for the token ID; when it is set, it takes precedence over `token_id` |
| `token_key_env` | text, a variable name | `BH_TOKEN_KEY` | the same for the key |
| `verify_tls` | `true`, `false`, or a file path | `true` | with `true` the certificate must be trusted by Windows or Python. With a path, it is the certificate of your internal CA in PEM (a relative path is next to `collector.json`). With `false` nothing is checked |
| `sharphound` | text (a path), or a list (a command) | `SharpHound.exe` | the SharpHound to run; a relative path is next to `collector.json` |
| `collection_methods` | text | `All` | the `-c` option of SharpHound (for example `All`, `DCOnly`, `Session`) |
| `sharphound_args` | list of texts | `[]` | other SharpHound options, added as they are (for example `["--Throttle", "200"]`) |
| `purge` | `true` / `false` | `true` | with `true` the AD data is purged before the upload, so BloodHound only holds the AD of this run and a fixed path disappears from the graph. With `false` the data is uploaded on top of the current data and nothing is ever deleted |
| `collect_timeout_minutes` | whole number, 0 or more | `0` | SharpHound is stopped if it is still running after this time, and nothing is loaded; `0` means no limit |
| `load_timeout_minutes` | whole number, 0 or more | `0` | the purge, the ingestion and the analysis must finish within this time, otherwise the run stops with code 3; `0` means no limit |
| `output_dir` | text (a folder) | `output` | where the collector writes everything (see below); a relative path is next to `collector.json` |
| `ad_source_kind` | text | `Base` | the BloodHound source kind of the AD data, which is the one purged. You should not change it |

## What it writes

```
output\
  <date>_BloodHound.zip   the zip of this run
  history\                the zips of the earlier runs (never deleted, you clean it up yourself)
  collector.log           the log of every run, one after the other
  sharphound.log          the output of SharpHound for this run only
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | the data was collected and loaded |
| 2 | SharpHound produced no zip, or a zip without any domain, and BloodHound was not touched |
| 3 | the loading failed (purge, upload, ingestion or analysis), and the zip stays in `output\` so you can load it by hand |
| 4 | the settings are wrong or BloodHound cannot be reached |

## Safety rules

- The purge never deletes the Tier Zero selectors (`deleteAssetGroupSelectors`) or the file ingest history.
- The upload only starts once BloodHound has run the purge, because the purge cancels every ingest job in progress.
- If the purge fails (BloodHound is idle again but the AD data is still there), the run stops with code 3 and
  nothing is uploaded. On a big BloodHound 9.3 database with Neo4j, the purge can run out of memory because it deletes
  everything in one transaction. In that case set `"purge": false`, or start again from an empty graph database.
- A domain that SharpHound cannot reach is not in the zip, so with the purge its data leaves BloodHound. The log lists
  the trusted domains that are not in the zip.
