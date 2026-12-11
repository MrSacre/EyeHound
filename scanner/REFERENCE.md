# EyeHound scanner reference

This page describes everything you can configure in the scanner and explains how it works. If you are installing it
for the first time, start with the [README](README.md), because most installations only need the `eyehound.env`
file.

- [Settings](#settings)
- [Changing the rules we ship](#changing-the-rules-we-ship)
- [Outputs](#outputs)
- [Events](#events)
- [Alert rules and posture rules](#alert-rules-and-posture-rules)
- [Writing your own rules](#writing-your-own-rules)
- [Exposure and severity of the attack paths](#exposure-and-severity-of-the-attack-paths)
- [Report and HTTP API](#report-and-http-api)

## Settings

The settings go in `config/eyehound.yaml`. This file is optional, and every setting you leave out keeps its default
value. The BloodHound key, the outputs and the report token are not in this file but in `eyehound.env`. You can find
an example with every key in [examples/config/eyehound.yaml](examples/config/eyehound.yaml).

| Key | Default | What it does |
|---|---|---|
| `poll_interval` | `300` | the number of seconds between two checks for a new BloodHound analysis in watch mode |
| `new_rules` | `enabled` | set it to `disabled` if you want the rules added by an update to stay off until you enable them |
| `disabled_categories` | `[]` | turns off whole categories of rules, for example `[Hygiene]` |
| `rule_timeout` | `300` | the number of seconds a rule may run |
| `max_items` | `5000` | the maximum number of findings a rule keeps in one run. A rule that reaches it is marked "cut" in the report, and its known findings that are not in the answer are kept as they were instead of being sent as gone |
| `stale_domain_days` | `30` | the number of days without new data after which a domain is reported as no longer collected (a warning, not an alert); `0` turns it off |
| `freshness_days` | `7` | objects and edges not seen within this number of days before the last collection of their domain are left out (see [Freshness](#freshness)); `0` turns it off |
| `exposure` | | the scale used to turn the exposure into a severity (see [Exposure](#exposure-and-severity-of-the-attack-paths)) |
| `report` | | the curves shown in the report (see [Trend curves](#trend-curves)) |
| `rules` | | your changes to the rules we ship (see [Changing the rules we ship](#changing-the-rules-we-ship)) |
| `outputs` | `[]` | outputs you need on top of the ones of `eyehound.env` (see [Outputs](#outputs)) |

If you edit the YAML files in a text editor, the JSON Schema of `eyehound.yaml` and of a rule file are in
`dist/schema/`. With VS Code and its YAML extension, you can add this to your `settings.json` to get completion and
errors while you type:

```json
"yaml.schemas": {
  "/path/to/EyeHound/dist/schema/eyehound.schema.json": "eyehound.yaml",
  "/path/to/EyeHound/dist/schema/rule.schema.json": "rules/**/*.y*ml"
}
```

## Changing the rules we ship

The rules we ship are inside the Docker image, so you should never copy them into `config/`. To change one of them,
add its id under `rules:` in `config/eyehound.yaml` with only what you want to change. The id is the name in brackets
on each line of `scan`, and it is also shown in the report.

```yaml
rules:
  computers-without-laps:
    enabled: false
  users-password-age:
    params: {max_days: 180}
    severity: high
  tier-zero-choke-points:
    realert_after: 30d
    exclude:
      - objectid: S-1-5-21-1111111111-2222222222-3333333333-1105
        reason: migration account, removed in Q2
        until: 2027-06-30
```

| Key | What it does |
|---|---|
| `enabled` | set it to `false` to turn the rule off |
| `severity` | the severity of its findings, one of `info`, `low`, `moderate`, `high` and `critical` |
| `params` | the thresholds of the rule, which are listed in its description in the report. A new value starts the rule again from a baseline, so the findings that come from your change are not sent as if the AD had changed |
| `exclude` | findings you accept, given by an `objectid` (the object, the holder or one of the targets) or by the `key` of a finding; a `reason` is required and `until` is optional |
| `realert_after` | sends the finding again if it is still there after this time, for example `30d` or `12h` |
| `max_items` | the maximum number of findings of this rule in one run, instead of the global `max_items`; it is the value that replaces `{{max_items}}` in the rule's query |

## Outputs

In watch mode the scanner sends the changes to your outputs. The easiest way to set them up is in `eyehound.env`,
where each tool has its own block that you only need to uncomment:

| Variables | Where the events go |
|---|---|
| `XSIAM_URL`, `XSIAM_TOKEN` | the Cortex XSIAM HTTP collector, as NDJSON. Any other collector that accepts NDJSON with a token in the `Authorization` header works the same way |
| `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN` | a Splunk HTTP Event Collector, with one `{"event": ...}` per line and the sourcetype `eyehound`. You can give the token with or without its `Splunk ` prefix |
| `WEBHOOK_URL` | Slack, Mattermost and the other chat or ticket tools that accept a `{"text": ...}` message, with one message per event |
| `EVENTS_FILE` | a file in the data volume, for example `events.ndjson`, with one event per line |

If you need more than that, for example two webhooks, every finding at every run or the findings that disappear, you
can list outputs in `config/eyehound.yaml`. They are added to the ones of `eyehound.env`. The secrets still stay in
`eyehound.env`, and the YAML file only gives the name of the variable that holds them, so you can put your config
folder in git without leaking anything.

```yaml
outputs:
  - type: webhook
    url_env: SECOND_WEBHOOK_URL      # the name of a variable of eyehound.env, not the URL itself
    template: "[EyeHound] {severity} {rule_name}: {text} ({environment})"
  - type: http
    url_env: XSIAM_URL
    token_env: XSIAM_TOKEN
    emit: all
    gone: true
```

| Key | What it does |
|---|---|
| `type` | `http` for XSIAM, Splunk HEC or any NDJSON collector, `webhook`, or `file` |
| `url` / `url_env` | the address, or the name of the variable of `eyehound.env` that holds it |
| `token_env`, `header` | the name of the variable that holds the token, and the header it is sent in (`Authorization` by default) |
| `format` | `ndjson` (the default) or `hec` for Splunk |
| `emit` | `changes` (the default) sends only the new findings, `all` sends every finding at every run if you prefer to deduplicate in your SIEM |
| `gone: true` | also sends an `item_gone` event when a finding disappears, which is useful to close the alert in your SOAR |
| `insecure: true` | does not check the TLS certificate of that output (write `true` without quotes, the text `"true"` is refused) |
| `path` | for a `file` output, the name of the file in the data volume |
| `template` | for a `webhook` output, the text of the message, which can use `{event}`, `{rule_id}`, `{rule_name}`, `{severity}`, `{category}`, `{text}`, `{principal}`, `{environment}`, `{key}` and `{data_as_of}` |

When an output does not answer, the other outputs still get their events. The events of the output that failed are
kept in `/data/outbox` (up to 20,000 per output) and sent again in the right order at the next check, every
`poll_interval`, without waiting for a new BloodHound analysis. These events belong to the address of the output, so
if you change its URL they are not sent to the new one: they stay in `/data/outbox` and the log says so. An output that
answers with a redirect counts as failed, since following it would send your token to another address. Webhooks do not
receive the run metrics.

If the container stops in the middle of a run, nothing is lost: the scanner saves what it found only after the events
went out or into the outbox, so the next run finds the same changes and sends them. When a rule fails, for example on a
timeout, the scanner runs the same analysis again at the next two checks, so that the rule does not wait for the next
collection.

## Events

Each event is one JSON object. Every event has a `schema_version`, a `time` (when the event was created, also used
in the Splunk HEC envelope) and a `data_as_of` (the date of the BloodHound analysis it comes from). The
`schema_version` only changes when a field is renamed or removed, and new fields can be added without changing it,
so a parser or a correlation rule can know which format it is reading.

| Event | When it is sent |
|---|---|
| `item_appeared` | a new finding of an alert rule. It contains the `rule` (`id`, `name`, `category`), the `severity`, the `key`, the `environment` (the domain or the Entra tenant), the `text`, the `principal`, the `remediation` and `first_seen`, and for a path also the `edge`, the `targets` and the `target_count` |
| `item_realert` | a finding that is still there after the `realert_after` of its rule, for example because the alert was closed without fixing anything |
| `item_escalated` | a known finding whose severity went up because its exposure grew. It contains the `previous_severity` and the new `severity`. It is only sent when the severity goes up, never when it goes down |
| `item_gone` | a finding that disappeared, only sent to the outputs with `gone: true` |
| `item_present` | a finding that was already known, sent at every run but only to the outputs with `emit: all` |
| `run_metrics` | sent at every run, with the status and the counts of every rule overall and per domain (`rules`), the exposure per domain (`exposure.by_environment` with `principals`, `of` and `percent`, and `partial`), `collection`, `freshness`, `stale_domains` and `warnings`. You can draw your posture curves from it |
| `config_error` | `eyehound.yaml` was refused and the scanner keeps running with the last valid config. A broken rule file does not send this event, it shows up as a warning in `run_metrics` |

The `severity` of an event is the severity of the finding. For most rules it is the severity of the rule, but for the
attack path rules it comes from the exposure of the finding (see below), which is then given in `exposure` with
`percent`, `principals`, `of` and `partial`. The `remediation` explains how to fix the kind of right of the finding
when we have a line for it, and otherwise gives the advice of the rule.

The `key` of a finding never changes, so you can deduplicate on `rule.id` and `key` in your SIEM or SOAR. The
`principal` is the object to act on, which is the account for a rule that returns objects and the holder of the right
for a path. It has the same format as the objects returned by the EyeHound enrichment commands (`name`, `objectid`,
`kind` such as `user`, `computer`, `group` or `domain`, and `tier_zero`), so a playbook can pass `principal.objectid`
to `!eyehound-summary` as it is.

```json
{"schema_version": 1, "event": "item_appeared", "time": "2026-12-09T20:29:46Z", "data_as_of": "2026-12-09T20:21:07Z",
 "rule": {"id": "tier-zero-choke-points", "name": "Non-Tier Zero principals with control of Tier Zero",
          "category": "Tier Zero"},
 "severity": "low",
 "key": "S-1-5-21-319002429-894067242-2510280431-1113|GenericAll|SEVENKINGDOMS.LOCAL",
 "environment": "SEVENKINGDOMS.LOCAL",
 "text": "ACROSSTHENARROWSEA@SEVENKINGDOMS.LOCAL -[GenericAll]-> KINGSLANDING.SEVENKINGDOMS.LOCAL",
 "principal": {"name": "ACROSSTHENARROWSEA@SEVENKINGDOMS.LOCAL",
               "objectid": "S-1-5-21-319002429-894067242-2510280431-1113", "kind": "group", "tier_zero": false},
 "edge": "GenericAll",
 "targets": [{"name": "KINGSLANDING.SEVENKINGDOMS.LOCAL", "objectid": "S-1-5-21-319002429-894067242-2510280431-1002",
              "kind": "computer", "tier_zero": true}],
 "target_count": 1,
 "exposure": {"percent": 0.0, "principals": 0, "of": 22, "partial": false},
 "remediation": "Remove the ACE granting the holder Full Control (GenericAll) on the target, or on the OU / container it is inherited from.",
 "first_seen": "2026-12-09T20:29:46Z"}
```

Posture rules, such as password age or inactive accounts, do not send alerts. Their counts are only sent in
`run_metrics`. The biggest of them (inactive users, computers without LAPS, passwords that never expire or are too
old, SID history) only count the objects per domain without listing them, so the figures stay exact whatever the size
of the domain.

The attack paths into Tier Zero and the rights of large groups are grouped, with one finding per holder, kind of
right and domain, which lists the objects it reaches in `targets` (at most 100 in an event, `target_count` gives the
total). When a holder that was already reported gets a new target, it does not send a new alert.

The large groups are the default ones (Everyone, Authenticated Users, Domain Users, Domain Computers, Users, Guests,
Anonymous and the groups they are nested in), and any other group that holds 20 % of the enabled users of its domain,
directly or through the groups directly inside it. The second case is the rule `large-groups-control`, with
`params: {min_percent: 20, min_members: 50}`. When a large group has a right into Tier Zero, it is reported as a
critical finding by `tier-zero-choke-points`, and the large group rules report its rights on everything else. The
rule `foreign-members-of-tier-zero-groups` leaves out the Enterprise Admins of the forest root in the other domains of
the same forest, because that is how AD is set up by default.

## Alert rules and posture rules

Every rule has a `kind`, which decides what the scanner does with its findings:

| `kind` | What is sent to the outputs | Where it is shown | What it is for |
|---|---|---|---|
| `alert` | one `item_appeared` event for each new finding, which becomes an alert in your SIEM or SOAR, and `item_gone` when it disappears if the output asks for it | the report, with the findings to fix first, the rules and every finding | detecting changes, for example a path that just appeared |
| `posture` | nothing for each finding, only the count per domain in `run_metrics` at every run | the report, with the rules, every finding and a trend curve if you add it | following hygiene over time, where the goal is to see the count go down |

A rule also has an `items` shape, which decides what one finding is:

| `items` | One finding per | What is stored | Allowed for |
|---|---|---|---|
| `nodes` (the default) | object (account, computer, group...) | every object, with its first and last run | both kinds |
| `edges` | edge of a path, or with `group: holder` one finding per holder, kind of right and domain with all its targets | every edge or group | both kinds |
| `counts` | no finding, only a number per domain (`RETURN n.domain AS environment, count(n) AS count`) | the counts only, exact and without limit | `posture` only, for big volumes such as 100,000 inactive accounts |

On an `alert` rule with `items: edges`, `exposure: true` measures how many accounts can reach the holder of each
finding and sets its severity from it (see [Exposure](#exposure-and-severity-of-the-attack-paths)).

We ship rules of both kinds and you can change all of them. For example `users-password-age` is a posture rule that
counts, and `tier-zero-choke-points` is an alert rule with edges and exposure. If you want alerts from a posture rule,
copy it under your own id with `kind: alert` and `items: nodes`, because a count has no object to alert on.

### Trend curves

The report draws one curve for each entry of `report.trends` in `eyehound.yaml`. An entry can be `exposure` (the
number of exposed accounts) or the id of any rule, including yours, with at most 8 curves. The default is:

```yaml
report:
  trends: [exposure, tier-zero-principals, kerberoastable-users, users-password-age, users-inactive]
```

A curve shows the total of the rule over the last runs, or the total of one domain when you pick a domain. A rule that
did not run has no curve, and an id that is not a rule shows up as a warning. The count of every rule is also in
`run_metrics` at every run, overall and per domain, so you can draw any curve you want in your SIEM.

## Writing your own rules

Your rules go in your `config/rules/` folder, next to `eyehound.yaml`, and not in the `scanner/rules/` folder of the
repo:

| Folder | What it contains | How it gets to the scanner |
|---|---|---|
| `config/rules/` | your rules | read at every run, without rebuilding, and kept when you update the image |
| `scanner/rules/` | the rules shipped with EyeHound | copied into the image when it is built |

A rule added to `scanner/rules/` before building the image also runs, but you would have to merge it again and rebuild
at every update of EyeHound. To change one of our rules (a threshold, the severity, exclusions, or to turn it off),
use `rules:` in `eyehound.yaml` instead. To replace one of our rules completely, give your file the same id.

Each rule is one `.yaml` or `.yml` file, in `config/rules/` or in any folder under it, for example `rules/okta/` or
`rules/team-a/`. Hidden folders such as `.git` are skipped, so the folder can be a git repository. Start the id of
your rules with `custom-` so that it never conflicts with one of ours:

```yaml
id: custom-tier-zero-with-email
name: Tier Zero users with an email address
kind: alert                 # alert: the changes are sent; posture: the findings are only counted
severity: low
category: Custom
description: Tier Zero accounts that receive mail are phishing targets.
requires: {kinds: [Tag_Tier_Zero]}
cypher: |
  MATCH (u:User)
  WHERE (u:Tag_Tier_Zero) AND u.email IS NOT NULL AND u.enabled = true
  RETURN u
  LIMIT {{max_items}}
remediation: Remove the mailbox, or give the admin a separate account for mail.   # sent with every alert
```

Here is a second example, a posture rule that counts per domain. If you add `custom-users-password-expired` to
`report.trends`, the report shows its curve:

```yaml
id: custom-users-password-expired
name: Enabled users with an expired password
kind: posture
items: counts
severity: low
category: Custom
description: Enabled users whose password is older than {{max_days}} days and set to expire.
params: {max_days: 90}
cypher: |
  MATCH (u:User)
  WHERE u.enabled = true AND u.pwdneverexpires = false
  AND u.pwdlastset < (datetime().epochseconds - ({{max_days}} * 86400))
  AND NOT u.pwdlastset IN [-1.0, 0.0]
  RETURN u.domain AS environment, count(u) AS count
remediation: Find why these accounts are still enabled with an expired password (unused accounts, services).
```

A few things to know when you write a rule:

- The query returns nodes (`items: nodes`, one finding per node) or paths (`items: edges`, one finding per edge). With
  `group: holder` you get one finding per holder and kind of right. A posture rule can also count per domain with
  `items: counts` and `RETURN n.domain AS environment, count(n) AS count`, in which case there is no list, no limit
  and no `exclude`.
- A query that returns nodes or paths must end with `{{max_items}}`, which the scanner replaces by the limit of the
  rule. The scanner can also fill in these values:
  - `{{traversable_edges}}` is the list of the attack path edges of your BloodHound;
  - `{{control_edges}}` is the same list without `MemberOf`, to check whether a group holds a right without following
    the nesting;
  - `{{fresh_session}}` is a condition that is true when a session is recent, which means within
    `exposure.session_max_age` days of the newest session of the computer's domain. Name the computer `s` and the
    session `r`, as in `MATCH (s:Computer)-[r:HasSession]->(t) WHERE {{fresh_session}}`;
  - `{{fresh_node}}` is a condition that is true when the node `n` was seen within `freshness_days` of the last
    collection of its domain or tenant, as in `MATCH (n:User) WHERE n.enabled = true AND {{fresh_node}} RETURN
    n.domain AS environment, count(n) AS count`. A counting rule needs it, because its rows cannot be checked after
    the query, and the counting rules we ship use it;
  - your own `params`, for example `{{days}}` with `params: {days: 90}`.
- The `name`, `description` and `remediation` can show a param too. For example "no logon for {{days}} days" becomes
  "no logon for 90 days" in the report, the CSV and the events, with the value set under `rules:` in `eyehound.yaml`
  if there is one.
- `requires` skips the rule, and says why, when the graph has no node or edge of a kind (`kinds`, `edges`) or when
  BloodHound is too old (`bloodhound: '>=9.0'`).
- `exposure: true`, with `items: edges`, measures the exposure of each finding from its holder and sets its severity
  from it (see [Exposure](#exposure-and-severity-of-the-attack-paths)). It is meant for rules whose holder gets into
  Tier Zero.
- `edge_label: ESC2` shows the name of the attack on the edge of the finding in the report's graph, as "ESC2
  (Enroll)", when the edge is only the right that opens the attack. BloodHound has no ESC2 or ESC15 edge, so those
  rules look for `Enroll` on a vulnerable template. It only changes the display, and the findings, their keys and the
  events keep the real edge.
- The findings of `items: edges` rules come with how to fix their kind of edge (`GenericAll`, `DCSync`, `ADCSESC1`,
  `AZMGGrantRole`...). 97 of the 109 attack path edges of BloodHound and the Graph permissions have a line, in
  `eyehound_scanner/remedies.py`. This line is shown in the finding card of the report and in the `remediation` of the
  events, next to the remediation of the rule. A rule can replace a line or add one with `edge_remediation`, for
  example `edge_remediation: {GenericAll: "Our delegation model: ..."}` (at most 1,000 characters per edge kind). An
  edge kind without a line only gets the remediation of the rule.
- A query that writes to the graph (`CREATE`, `SET`, `DELETE`...) is refused.

The files are read again at every run, so you do not need to restart anything. You can check them first with
`docker compose run --rm eyehound validate --live`, which also runs each enabled rule once against BloodHound and
exits with code 1 when something needs to be fixed. Nothing you write can stop the scanner:

- a rule file with a mistake (invalid YAML, a missing key, a query that writes, an id already used by another of your
  files) is put aside on its own. If it ran before, its last valid version keeps running, otherwise it is skipped, and
  the rest of your rules still run. A warning gives the file and the problem in the logs, the report and
  `run_metrics`;
- a mistake in `eyehound.yaml` keeps the whole last valid config, because a config read halfway could lose an
  exclusion or an output. The error is logged with the file and the line, and a `config_error` event is sent.

## Exposure and severity of the attack paths

Finding a path into Tier Zero is a fact, but how bad it is depends on how many people can use it. For the rules with
`exposure: true` (`tier-zero-choke-points`, `tier-zero-container-control`, `tier-zero-sessions`,
`tier-zero-untagged-ca-hosts`, `adcs-esc2-templates` and `adcs-esc15-templates`), the scanner measures the exposure of
each finding at every run. The exposure is the number of enabled users and computers outside Tier Zero that have an
attack path to the holder, directly or through other objects (group nesting, admin rights, sessions...), as a share
of all those of the finding's domain. The severity depends on it, because 30 accounts out of 80,000 able to use ESC1
is not the same finding as Domain Users being able to.

By default the share is computed on the finding's forest (`scope: forest`). The scanner groups the domains by their
`SameForestTrust` links at every run, because a forest is the security boundary in Microsoft's model: the Tier Zero of
a child domain controls the whole forest, and 10 accounts of a child domain of 18 accounts are not many in a big
forest. The domains that were counted are listed in `exposure.forest`. With `scope: domain` only the finding's domain
is counted. Each Entra tenant is counted on its own. When the only accounts that reach the holder come from other
forests (for example a group of your forest that contains users of another forest), the share is computed on those,
which are named in `exposure.from`.

The scale is set in `config/eyehound.yaml`:

```yaml
exposure:
  critical: 95          # % of the domain exposed from which a finding is critical
  high: 80              # % from which it is high
  moderate: 40          # % from which it is moderate
  minimum: low          # the severity below moderate (set it to moderate so a path into Tier Zero never goes lower)
  session_max_age: 7    # sessions not seen within 7 days of the newest one do not count (0: they all count)
  timeout: 600          # seconds of the walk; after that, only the domain figures are kept and the findings keep
                        # the severity of their rule
  scope: forest         # forest: the share of the finding's forest; domain: the share of its domain only
  enabled: true
```

With the default scale (critical from 95 %, high from 80 %, moderate from 40 %, low below), only a path open to
nearly every account is critical on a big AD. It is a starting point that you can tune to your AD. Sessions
(`HasSession`) show habits and not live logons, and in a BloodHound database that keeps old collections they pile
up, which is why `session_max_age` exists. The session of a disabled account never counts. When you exclude a
finding, its alerts stop but its holder still counts in the exposure of the domain, because the path is still there.
On an AD of about 280,000 accounts, the walk takes about 80 seconds. The report shows the exposure of each domain over
the runs.

The report also lists the top fixes, which are the objects that the attack paths of many accounts go through (for
example a group that reads the LAPS password of hundreds of computers, or an account that is admin of every server).
For each of them it shows the share of the exposure that fixing it removes, and how many objects you need to fix to
remove half of it. These are not alerts but a way to know where to act first. Many of them are not holders of a
choke point, because they sit further up the paths.

Two kinds of paths into Tier Zero have their own rule. The first is a Tier Zero account with a session on a computer
outside Tier Zero (`tier-zero-sessions`). The fix is to stop those logons, or to tag the computer as Tier Zero if it
is an admin workstation or a jump server. The second is a certificate authority host outside Tier Zero
(`tier-zero-untagged-ca-hosts`). SpecterOps counts CA servers as Tier Zero, but depending on its version and its rules
BloodHound may not tag them, so you should tag them in BloodHound.

### Stale domains

When the newest object of a collected domain is older than `stale_domain_days` (30 days by default), the domain is
reported as no longer collected. It is a warning in the logs, the report and `run_metrics` (`stale_domains`), and not
an alert. Its findings stay, but they describe the AD as it was at its last collection.

### What the collection could read on the computers

The local groups (admins, RDP, remote users) and the sessions are read on each computer and not from LDAP, and the
collector's account often cannot read them. At each run the scanner reads the data quality stats of BloodHound for
each collected domain, which give the share of computers with local group data and with sessions. They are sent in
`run_metrics` (`collection`, for example `{"CORP.LOCAL": {"local_groups": 0.07, "sessions": 0.2, "computers": 74725,
"as_of": ...}}`) and shown in the report in the "local groups read" and "sessions read" columns of the domains. Under
50 % of local groups, the report shows a warning, because most admin and RDP paths are then missing and the exposure
is lower than the reality.

### Freshness

BloodHound CE never deletes what a new collection no longer sees. A user removed from a group stays a member in the
graph, and a deleted account keeps its rights. The scanner handles this when it reads the data: an object or an edge
that was not seen within `freshness_days` (7 days by default) before the last collection of its own domain is left
out of the findings and of the exposure, so a fixed finding ends with an `item_gone`. Each domain has its own
reference date, so a domain that is no longer collected keeps the state of its last collection (and gets the warning
described above).

Each kind of data is judged this way, whatever the BloodHound version:

- the objects, and the edges collected from LDAP (memberships, ACLs, delegations, trusts...), by their own date;
- the edges that BloodHound computes at each analysis (ADCS ESC, `Owns`, `DCSync`...), which carry the date of the
  analysis or no date at all, by the two objects at their ends;
- the local rights (`AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, local group memberships), by the date the local
  groups of the computer were last read, compared with the newest read in its domain, so that a DCOnly collection does
  not remove them;
- the sessions, with `session_max_age` (see above).

When there is a doubt (no date, or a check that fails), the data is kept. There is one known limit: an edge that
BloodHound computes from data that is itself out of date (for example an ADCS ESC edge from the enrollment rights of a
deleted template) is not caught as long as both of its ends are fresh. If your collector purges the database at each
collection, you can set `freshness_days: 0` or leave it as it is, since nothing is ever older than the last
collection. `run_metrics.freshness` tells you what was left out (items per rule and edges of the walk).

## Report and HTTP API

In watch mode the scanner writes `/data/report.html` at every run, and `scan --html > report.html` gives you the same
page once. It is a single file that contains its data, so it works when you open it from your disk, send it by mail
or let the container serve it. A domain picker at the top filters every view.

The **Attack paths** view is split in three parts, each the height of the window. On the left you find the alert rules
that have findings, the worst first (by severity, then by exposure). In the middle there is the graph of a finding,
and under it the findings of the selected rule, one per line with the holder, the right, the target and the exposure.
The list can be searched, the domain is shown in grey and the full names appear on hover.

The graph shows what reaches the holder up to two hops back (the objects reached by the most others first, and the
rest as a count), the holder, its edge (named after the attack when the rule has an `edge_label`) and the Tier Zero
objects it controls. Behind a certificate template, it also shows the chain to the domain (its CAs and NTAuth). You
can drag to move, zoom with the scroll wheel or the buttons, and "Full screen" hides the lists and the table (Esc
brings them back). When you hover an edge, it is shown in red with the rest of its path.

On the right you find what you selected: the finding (exposure, accounts with a path, direct controllers, first seen,
why it has this severity, how to fix its edge, then the description, remediation and references of the rule), an
edge you clicked (from, to, and how to fix that kind of edge) or an object you clicked. The graph comes from the
exposure walk, so when the exposure is off, failed or took too long, it only shows the holder and its targets.

![Attack paths: a finding, its graph and how to fix its edge (GOAD lab)](docs/report-attack-paths.png)

The **Posture** view shows the key figures (exposure, size of Tier Zero, critical and high findings, findings that
appeared and disappeared in this run), the exposed accounts over the runs, the top fixes, each domain (exposure,
findings, no longer collected) and the trend curves of `report.trends`.

![Posture: exposure, top fixes, domains (GOAD lab)](docs/report-posture.png)

The **Hygiene** view lists the posture rules with their count, its change and its curve, and you can open a rule to
see its findings or its count per domain. The rules without findings and the rules that did not run are folded, with
the reason they did not run (a missing kind of data, or a BloodHound version too old).

The page only runs its own script, which is enforced by a Content-Security-Policy with the hash of the script. The
graphs are laid out by [dagre](https://github.com/dagrejs/dagre) (MIT), which is embedded in the page with its
license. Object names come from the AD and are always written as text, never as HTML. The page holds at most 500
findings per rule, and `/api/items/<rule id>` gives all of them.

At each run the scanner also writes every finding of every rule to `/data/findings.csv`, one per row, with the rule,
the severity, the domain, the first time it was seen, the principal, the edge, the targets, the exposure and how to
fix it. The file is in UTF-8 with a BOM so that Excel reads it correctly, and a value that starts with `=`, `+`, `-`
or `@` gets a quote first, since anyone can choose an AD name. The report links to it in its header.

To let the container serve the report, set `REPORT_TOKEN` in `eyehound.env` and open
`http://127.0.0.1:8090/report?token=<token>`. The token is required because the report is a map of the weaknesses of
your AD. The port 8090 is the one published in `compose.yaml`, since BloodHound often uses 8080 on the same host.
After the first visit the token is kept in a cookie and removed from the address, so it does not stay in your
browser history. Every route is read-only and needs the token, which can be given
in the cookie, with `?token=` or in the header `Authorization: Bearer <token>`:

| Route | What it returns |
|---|---|
| `/report` | the report |
| `/findings.csv` | every finding as CSV |
| `/api/items/<rule id>` | the current findings of a rule as JSON, in the same format as the events |
| `/api/history/<rule id>` | the count of the rule over the last runs, oldest first (`{"points": [{"data_as_of": ..., "count": ...}]}`). Add `?environment=CORP.LOCAL` for one domain and `?limit=` for more than 30 runs. Use `exposure` instead of a rule id to get the number of exposed accounts |
| `/api/runs`, `/api/rules` | the list of the runs, and the rules with their last status |
