<p align="center"><img src="logo.png" alt="EyeHound" width="220"></p>

<p align="center">Weaponize BloodHound for the blue team's needs</p>

---

EyeHound is a project made of several parts.

The first is the EyeHound library, which enriches accounts and identities. Starting from an account, it quickly maps
its access points, the lateral movements its permissions allow, and the other objects that might belong to it
without a direct link.

The second is the scanner, which monitors your Active Directory and Entra ID through BloodHound, to track changes in
your security posture and detect new vulnerabilities as they appear.

EyeHound is an independent project, not affiliated with SpecterOps. It only talks to the BloodHound CE REST API. Some
parts of the scanner are inspired by the BloodHound Enterprise approach.

# EyeHound library

## What it does

| Function | |
|---|---|
| `resolve(name)` | find users, computers and groups (AD and Entra) from any name an alert gives: `jdoe`, `CORP\jdoe`, `jdoe@corp.local`, `SRV01$`, an FQDN, a UPN, an email, a SID or a GUID |
| `footprint(name)` | every object whose name or description mentions the identity: `LT-JDOE-01`, a service account with `owner: jdoe` |
| `identities(obj)` | the other accounts of the same person, across forests and Entra, with a confidence level |
| `relations(obj)` | sessions, admin rights, group memberships, who controls the object and what it controls |
| `path_to_tier0(obj)` | shortest attack path from the object to Tier Zero, with each hop and right |
| `summary(obj)` | one SOAR-ready card that combines all of the above |

## How to use

```python
from eyehound import EyeHound

eh = EyeHound("https://bloodhound.corp", token_id, token_key)   # or EyeHound.from_env()

for obj in eh.resolve("jdoe"):
    card = eh.summary(obj)
    print(card["name"], card["path_to_tier0"].get("text"), card["risk_flags"])
```

`eyehound.py` is a single file without any dependency, so you can copy it next to your script or paste it into your
SOAR.

## Integrations

### Cortex XSIAM / XSOAR

The integration gives you the `!eyehound-summary`, `!eyehound-identities`, `!eyehound-path-to-tier0` commands and
three more. You only need to upload `dist/xsiam/integration-EyeHound.yml` and run it on an engine that can reach
BloodHound. The installation is explained in [integrations/xsiam](integrations/xsiam/README.md).

### Splunk SOAR

The app gives you the same actions in Splunk SOAR (get summary, get identities, get path to tier zero...). You install
`dist/splunk_soar/eyehound.tgz` from Apps → Install App, as explained in
[integrations/splunk_soar](integrations/splunk_soar/README.md).

## Documentation

[FUNCTIONS.md](FUNCTIONS.md) describes the input and the output of every function with real examples, and lists the
BloodHound versions that are supported.

# EyeHound scanner

The scanner runs in Docker and applies security rules to your BloodHound data. You can run it once to see every
finding in your terminal, or let it run after each new BloodHound analysis so that it sends what changed to your
SIEM, SOAR or chat.

```bash
cp eyehound.env.example eyehound.env     # BH_URL, BH_TOKEN_ID, BH_TOKEN_KEY
docker compose run --rm eyehound scan
```

```
[critical] [tier-zero-choke-points] DOMAIN USERS@ESSOS.LOCAL -[ADCSESC1]-> ESSOS.LOCAL  exposure 100.0 %
[high] [esc8-vulnerable-cas] ESSOS-CA@ESSOS.LOCAL
```

The installation and the configuration are explained in [scanner/README.md](scanner/README.md).

# Project

## Requirements

- Python 3.8 or later for the library and the SOAR integrations, with nothing else to install
- Docker for the scanner
- BloodHound CE 8.9 or later (tested from 8.3.1 to 9.11.0). Versions 8.3 to 8.8 also work if the Tier Management
  Engine is on (in Administration, Early Access features), which is the default on installs made with 8.3 or later
- A BloodHound API key, ideally of a user with the read-only role

## Roadmap

Planned:
- **OpenGraph extensions in the enrichment** (Jamf, Okta, GPO data...). The scanner can already run your own rules on
  any kind of node and its attack paths follow the OpenGraph edges, but `resolve`, `footprint` and `identities` only
  look at AD and Entra objects for now. Default rules for these sources will come with it.
- **Entra relations**: group memberships, roles and controllers of Entra users and groups (today only `synced`). I
  need an Entra data set to test it: feel free to contact me, or to contribute if you have one.
- **Automatic collection**, where the scanner holds the collection schedule (for example sessions several times a
  day) and the collector runs SharpHound on a Windows host, to get an analysis closer to continuous.

Ideas, contributions welcome:
- A web interface served by the scanner, to follow its results and edit its settings and rules. Today there is only
  the read-only report.
- An HTTP API in the scanner's container, for the SOARs that cannot run Python (Tines, Torq, Sentinel Logic Apps,
  ServiceNow).

## Development

- `python3 build.py` builds the files of `dist/` from the sources, which are the XSIAM / XSOAR integration, the
  Splunk SOAR app and the JSON Schema of the scanner's config. Run it after any change to `eyehound.py`,
  `integrations/` or `scanner/`.
- `for t in tests/test_*.py; do python3 "$t" || echo "FAILED $t"; done` runs the tests, which use fake BloodHound
  servers and need no network. The scanner tests need PyYAML, and the report test needs Playwright with Chromium (it
  is skipped without it).
- `collector/` contains a standalone script that runs SharpHound CE and loads the result into BloodHound, if you need
  one (see [collector/README.md](collector/README.md)).
- `sample/` contains the example data of SpecterOps and the collections of a GOAD lab, which you can load in your
  BloodHound CE to try EyeHound.
