# EyeHound scanner

The scanner runs security rules on your BloodHound CE data to find attack paths into Tier Zero, ADCS weaknesses,
delegation and Kerberos issues, Entra ID risks and a few posture indicators. It comes with 44 rules, most of them
taken from the [BloodHound Query Library](https://queries.specterops.io) (MIT), and you can turn them off, tune them
or add your own. It only reads from BloodHound through its API and never changes anything in it.

The scanner can be used in two ways. The first is `scan`, which runs the rules once and prints every finding in your
terminal, without keeping or sending anything. The second is `watch`, which runs after each new BloodHound analysis
and only sends what changed to your SIEM, SOAR or chat, and also keeps a report of your posture over time.

To use it you need Docker, BloodHound CE 8.9 or later (8.3 to 8.8 also work if the Tier Management Engine is on) and
the API key of a BloodHound user with the **Read-Only** role.

## Quick start

From the root of the repo, copy the example settings file and fill in your BloodHound URL and API key, then run a
scan. The first run also builds the Docker image, so it takes a bit longer.

```bash
cp eyehound.env.example eyehound.env     # fill in BH_URL, BH_TOKEN_ID and BH_TOKEN_KEY
docker compose run --rm eyehound scan
```

You get something like this:

```
EyeHound 1.0.0 | https://bloodhound.corp.local | 44 rules

[critical] [tier-zero-choke-points] DOMAIN USERS@ESSOS.LOCAL -[ADCSESC1]-> ESSOS.LOCAL  exposure 100.0 %
[high] [esc8-vulnerable-cas] ESSOS-CA@ESSOS.LOCAL
[moderate] [asrep-roastable-users] MISSANDEI@ESSOS.LOCAL
[low] [tier-zero-choke-points] JON.SNOW@NORTH.SEVENKINGDOMS.LOCAL -[AllowedToDelegate]-> WINTERFELL.NORTH.SEVENKINGDOMS.LOCAL  exposure 4.5 %
...
[count] [kerberoastable-users] ESSOS.LOCAL 1 | NORTH.SEVENKINGDOMS.LOCAL 3

6 rules skipped, BloodHound has no data for them (-v: which and why)
60 findings: 5 critical, 7 high, 29 moderate, 19 low (3 s, data as of 2026-12-09T20:21:07Z)
```

Each line is a finding, with its severity, the id of the rule that found it and the object concerned. When the
finding is an attack path, the line shows who holds which right on which object. The most severe findings come
first.

For the attack paths into Tier Zero, the scanner also measures the exposure, which is the share of the domain's
accounts that can actually use the path, and the severity depends on it. For example Domain Users holding ESC1 on a
template is critical, while a small helpdesk group holding the same right is much less so.

The `[count]` lines are not alerts but posture figures per domain, such as the number of kerberoastable users. Some
rules are skipped when BloodHound has no data for them, for example the Entra rules when you did not collect Entra.

You can change the output with these options:

| Option | |
|---|---|
| `-v` | shows under each finding the rule, why it has this severity, how to fix it and a link to open it in BloodHound |
| `-s critical,high` | keeps only these severities |
| `-r tier-zero-choke-points,esc8-vulnerable-cas` | runs only these rules |
| `--json` | one JSON object per finding, in the same format as the events sent to a SIEM |
| `--csv` | every finding as CSV |
| `--html` | the HTML report |
| `--no-color` | no colors (`NO_COLOR=1` works too) |

If you want to save the result in a file, add `-T` so that Docker does not change the output, for example
`docker compose run --rm -T eyehound scan --html > report.html`.

## Watch mode

Watch mode is what you run in production. It starts with:

```bash
docker compose up -d
docker compose logs -f
```

Every 5 minutes the scanner checks if BloodHound finished a new analysis, and scans it when it did. The scanner
compares one collection with the next, so a finding is as recent as your last SharpHound collection, and a change
that is made and undone between two collections is not seen. To know when a change happened and who made it, the AD
audit logs in your SIEM are still the source. The first run is
used as a baseline: the scanner records what it finds but does not send anything, otherwise the day you install it
your SIEM would receive every existing finding at once (you can still list them with `scan`). After that, only the
changes are logged and sent:

```
[new] [critical] [tier-zero-choke-points] HELPDESK@CORP.LOCAL -[GenericAll]-> DOMAIN ADMINS@CORP.LOCAL  exposure 96.2 %
[gone] [high] [kerberoastable-tier-zero] SVC_SQL@CORP.LOCAL
```

A finding that is still there is not sent again, unless you set `realert_after` on its rule. If a finding gets worse
because more accounts can reach it, it is sent again as `[escalated]`.

To send the changes somewhere, uncomment the block of your tool in `eyehound.env` and run `docker compose up -d`
again:

| In `eyehound.env` | Sends to |
|---|---|
| `XSIAM_URL`, `XSIAM_TOKEN` | the Cortex XSIAM HTTP collector, or any collector that accepts NDJSON |
| `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN` | a Splunk HTTP Event Collector |
| `WEBHOOK_URL` | Slack, Mattermost, or any webhook that accepts `{"text": ...}` |
| `EVENTS_FILE` | a file in the data volume |

Each change is sent as one JSON event that contains the rule, the severity, the object to act on and how to fix it.
The object has the same format as the one returned by the EyeHound SOAR commands, so a playbook can pass it to
`!eyehound-summary` directly. The format is described in [REFERENCE.md](REFERENCE.md#events).

The scanner also writes an HTML report at each run, with the attack paths and their graph, the posture of each domain
over time and the hygiene counts. To open it in your browser, set `REPORT_TOKEN` in `eyehound.env` and go to
`http://127.0.0.1:8090/report?token=<your token>`.

![Attack paths: a finding, its graph and how to fix its edge (GOAD lab)](docs/report-attack-paths.png)

## Changing the rules

If you want to change how the rules behave, create a `config/eyehound.yaml` file next to `compose.yaml`. You only
write what you want to change, the rest keeps its default value. The rule ids are the names in brackets in the
output of `scan`.

```yaml
rules:
  computers-without-laps:
    enabled: false                     # turn a rule off
  users-password-age:
    params: {max_days: 180}            # change a threshold
  tier-zero-choke-points:
    exclude:                           # accept a finding, with a reason and an end date
      - objectid: S-1-5-21-1111111111-2222222222-3333333333-1105
        reason: migration account, removed in Q2
        until: 2027-06-30
```

You can also write your own rules. Each rule is a YAML file in `config/rules/`, for example
`config/rules/custom-tier-zero-with-email.yaml`:

```yaml
id: custom-tier-zero-with-email
name: Tier Zero users with an email address
severity: low
description: Tier Zero accounts that receive mail are phishing targets.
cypher: |
  MATCH (u:User)
  WHERE (u:Tag_Tier_Zero) AND u.email IS NOT NULL AND u.enabled = true
  RETURN u
  LIMIT {{max_items}}
remediation: Remove the mailbox, or give the admin a separate account for mail.
```

The files are read again at each run, so there is no need to restart anything. Before that, you can check them with
`docker compose run --rm eyehound validate --live`, which also runs each rule once against BloodHound. If a file has
a mistake the scanner keeps running: a broken rule is skipped (or its last valid version is used), and a broken
`eyehound.yaml` is replaced by the last valid one. In both cases the logs and the report tell you why.

All the settings, the keys of a rule and the format of the events are described in [REFERENCE.md](REFERENCE.md).

## Updating

```bash
git pull
docker compose up -d --build
```

Your `eyehound.env`, your `config/` folder and the scanner's data are kept. A new rule, or a rule whose query
changed, starts again with a baseline.

## Troubleshooting

| You see | What to do |
|---|---|
| `HTTP 401` from BloodHound | the `BH_TOKEN_ID` / `BH_TOKEN_KEY` are wrong, or the key belongs to a deleted user |
| `certificate verify failed` | BloodHound uses an internal CA: put its certificate in `config/` and set `BH_VERIFY_TLS=/config/ca.pem` (or `false`, which is not secure) |
| `config refused` | the message gives the file, the line and the field to fix |
| `output http failed ... events kept` | your SIEM did not answer; its events are kept and sent again at the next check, the other outputs still got theirs |
| `/data is not writable by this user (uid 10001)` | you replaced the data volume by a folder of the host: run `chown -R 10001` on that folder |
| a rule is `skipped` | `scan -v` gives the reason, usually no such data in your graph or a BloodHound version too old |

To start from scratch (the next run will be a baseline again), run `docker compose down -v`.
