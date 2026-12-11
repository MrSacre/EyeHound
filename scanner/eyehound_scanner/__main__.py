import argparse
import json
import logging
import os
import pathlib
import shutil
import sys
import tempfile
import time

from eyehound import EyeHound, BloodHoundError

from . import __version__
from . import console
from .config import Config, ConfigError
from .report import build, write_all
from .exposure import fresh_session
from .fresh import fresh_node
from .rules import render, edge_builtins
from .outputs import event, Outputs
from .scan import Scanner
from .state import State

log = logging.getLogger("eyehound.scanner")
RULES_DIR = os.environ.get("EYEHOUND_RULES", str(pathlib.Path(__file__).resolve().parent.parent / "rules"))
CONFIG_DIR = os.environ.get("EYEHOUND_CONFIG", "/config")
DATA_DIR = os.environ.get("EYEHOUND_DATA", "/data")


def scan_once(scanner, config, state, data_as_of=None):
    run, summary, events, failures = scanner.run(data_as_of)
    write_all(DATA_DIR, build(run, summary, config, state, scanner.changes, failures, scanner.exposure, scanner.stale,
                                 scanner.paths, scanner.quality))
    # what changed, one line each; a finding still there is not repeated (only when realert_after says so)
    for e in sorted(events, key=lambda e: console.rank(e.get("severity"))):
        line = console.change_line(e)
        if line:
            log.info("%s", line)
    baseline = [rid for rid, s in summary.items() if s["status"] == "baseline"]
    if baseline and len(baseline) == len([s for s in summary.values() if s["status"] in ("ok", "baseline")]):
        log.info("[baseline] first run: %d findings recorded, only changes are logged from now on (scan lists them)",
                 sum(summary[rid].get("count") or 0 for rid in baseline
                     if config.rules.get(rid, {}).get("kind", "alert") == "alert"))
    else:
        for rid in sorted(baseline):
            log.info("[baseline] [%s] new or changed rule: %s findings recorded", rid, summary[rid].get("count"))
    for rid, s in sorted(summary.items()):
        if s["status"] == "failed":
            log.warning("[failed] [%s] %s", rid, s.get("reason"))
    changes = sum(1 for e in events if e["event"] in console.TAGS)
    log.info("run %s done: %d changes, %d rules", run["id"], changes, len(summary))
    return run


def scan(args):
    # one pass, nothing kept: every finding of the enabled rules, as nuclei shows its results. The state goes to a
    # temporary folder, the outputs get nothing, a watch running next to it is not touched
    color = console.use_color(sys.stdout, not args.no_color)
    out = sys.stdout
    tmp = tempfile.mkdtemp(prefix="eyehound-scan-")
    try:
        config = Config(RULES_DIR, CONFIG_DIR, tmp)
        try:
            config.load()
        except ConfigError as e:
            print("config refused:\n  " + "\n  ".join(e.problems), file=sys.stderr)
            return 2
        only = {r.strip() for r in (args.rules or "").split(",") if r.strip()}
        unknown = only - set(config.rules)
        if unknown:
            print(f"unknown rule: {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        wanted = {s.strip() for s in (args.severity or "").split(",") if s.strip()}
        if wanted - set(console.SEVERITIES):
            print(f"severity: one or more of {', '.join(console.SEVERITIES)}", file=sys.stderr)
            return 2
        client = EyeHound.from_env()
        state = State(os.path.join(tmp, "scan.db"))
        scanner = Scanner(client, config, state, tmp, send=False, only=only or None)
        enabled = [r for rid, r in config.rules.items() if r.get("enabled") and (not only or rid in only)]
        print(f"EyeHound {__version__} | {os.environ.get('BH_URL', '')} | {len(enabled)} rules", file=sys.stderr)
        started = time.monotonic()
        run, summary, _, _ = scanner.run()
        took = time.monotonic() - started

        if args.html:
            out.write(build(run, summary, config, state, scanner.changes, [], scanner.exposure, scanner.stale,
                            scanner.paths, scanner.quality)["report.html"])
            return 0
        if args.csv:
            out.write(build(run, summary, config, state, {}, [], None, None, None, None)["findings.csv"])
            return 0

        findings, counts = [], []
        for rid, s in sorted(summary.items()):
            rule = config.rules[rid]
            if s["status"] not in ("ok", "baseline"):
                continue
            if rule.get("kind") == "posture":
                counts.append((rule, s.get("by_environment") or {}))
                continue
            for v in state.items(rid).values():
                if not wanted or console.severity_of(rule, v["item"]) in wanted:
                    findings.append((rule, v["item"]))
        findings.sort(key=lambda f: (console.rank(console.severity_of(*f)), f[0]["id"], str(f[1].get("text"))))
        bh_url = os.environ.get("BH_URL")
        for rule, item in findings:
            if args.json:
                e = event("finding", run, rule, item)
                e.pop("time", None)
                out.write(json.dumps(e, default=str) + "\n")
                continue
            print(console.finding_line(rule, item, color), file=out)
            if args.verbose:
                print("\n".join(console.details(rule, item, bh_url, color)), file=out)
        if not args.json and counts and not wanted:
            print(file=out)
            for rule, by_env in counts:
                print(console.count_line(rule, by_env, color), file=out)

        out.flush()
        by_sev = {}
        for rule, item in findings:
            sev = console.severity_of(rule, item)
            by_sev[sev] = by_sev.get(sev, 0) + 1
        # a failed rule is always said; a skipped one (no Entra data, an older BloodHound) only with -v
        print(file=sys.stderr)
        skipped = 0
        for rid, s in sorted(summary.items()):
            if s["status"] == "failed" or (s["status"] == "skipped" and args.verbose):
                print(f"[{s['status']}] [{rid}] {s.get('reason')}", file=sys.stderr)
            skipped += s["status"] == "skipped"
        if skipped and not args.verbose:
            print(f"{skipped} rules skipped, BloodHound has no data for them (-v: which and why)", file=sys.stderr)
        parts = ", ".join(f"{n} {sev}" for sev, n in sorted(by_sev.items(), key=lambda x: console.rank(x[0])))
        print(f"{len(findings)} findings{': ' + parts if parts else ''} ({took:.0f} s, data as of "
              f"{run['data_as_of']})", file=sys.stderr)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def validate(config, live):
    try:
        used = config.load()
    except ConfigError as e:
        print("config refused:\n  " + "\n  ".join(e.problems))
        return 1
    if not used:
        print("config refused (the scanner keeps its last good config):\n  " + "\n  ".join(config.error))
        return 1
    for w in config.warnings:
        print("warning: " + w)
    enabled = [r for r in config.rules.values() if r.get("enabled")]
    if config.rule_files:
        print(f"config usable, but {len(config.rule_files)} rule file(s) need a fix (skipped or run in their last "
              f"valid version): {len(config.rules)} rules, {len(enabled)} enabled")
    else:
        print(f"config ok: {len(config.rules)} rules, {len(enabled)} enabled")
    if not live:
        return 1 if config.rule_files else 0
    # each enabled rule once against BloodHound, one item at most: catches a cypher BloodHound refuses
    client, failed = EyeHound.from_env(), 0
    builtins = {"max_items": 1}
    for rule in sorted(enabled, key=lambda r: r["id"]):
        try:
            edge_builtins(client, rule["cypher"], builtins)
            if "fresh_session" in rule["cypher"] and "fresh_session" not in builtins:
                builtins["fresh_session"] = fresh_session(client, config.settings["exposure"]["session_max_age"])
            if "fresh_node" in rule["cypher"] and "fresh_node" not in builtins:
                builtins["fresh_node"] = fresh_node(client, config.settings["freshness_days"])
            started = time.monotonic()
            client.cypher(render(rule, builtins), include_properties=False, timeout=60)
            print(f"  ok      {rule['id']} ({time.monotonic() - started:.1f} s)")
        except BloodHoundError as e:
            failed += 1
            print(f"  FAILED  {rule['id']}: {e}")
    return 1 if failed or config.rule_files else 0


def writable(path):
    # the container runs as uid 10001: a host folder mounted on /data must belong to it
    try:
        probe = os.path.join(path, ".write-test")
        with open(probe, "w"):
            pass
        os.remove(probe)
        return True
    except OSError:
        return False


def main():
    logging.basicConfig(level=os.environ.get("EYEHOUND_LOG", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="eyehound", description=f"EyeHound scanner {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="run the rules now and print every finding (nothing kept, nothing sent)")
    s.add_argument("-s", "--severity", help="only these severities: critical,high,moderate,low,info")
    s.add_argument("-r", "--rules", help="only these rule ids, comma separated")
    s.add_argument("-v", "--verbose", action="store_true", help="the fix and a BloodHound link under each finding")
    fmt = s.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="one JSON object per finding")
    fmt.add_argument("--csv", action="store_true", help="every finding as CSV")
    fmt.add_argument("--html", action="store_true", help="the HTML report")
    s.add_argument("--no-color", action="store_true", help="no colors (also NO_COLOR=1)")
    w = sub.add_parser("watch", help="scan each new BloodHound analysis, send what changed (the container's default)")
    w.add_argument("--once", action="store_true", help="one run now, whatever the last analysis, then exit")
    v = sub.add_parser("validate", help="check the config files")
    v.add_argument("--live", action="store_true", help="also run each enabled rule once against BloodHound")
    args = parser.parse_args()
    if args.command == "scan":
        logging.getLogger().setLevel(logging.WARNING)
        return scan(args)

    os.makedirs(DATA_DIR, exist_ok=True)
    if not writable(DATA_DIR):
        log.error("%s is not writable by this user (uid %d). Use a named Docker volume, or give the host folder to "
                  "that user (chown -R %d <folder>), or set user: in compose", DATA_DIR, os.getuid(), os.getuid())
        return 2
    config = Config(RULES_DIR, CONFIG_DIR, DATA_DIR)
    if args.command == "validate":
        return validate(config, args.live)

    try:
        config.load()
    except ConfigError as e:
        log.error("no valid config, cannot start:\n  %s", "\n  ".join(e.problems))
        return 2
    state = State(os.path.join(DATA_DIR, "eyehound.db"))
    client = EyeHound.from_env()
    scanner = Scanner(client, config, state, DATA_DIR)
    token = os.environ.get("REPORT_TOKEN", "")
    if token and not args.once:
        from .server import serve
        serve(8080, token, DATA_DIR, state, config)
        log.info("report served on port 8080 (published as set in compose.yaml)")

    if args.once:
        scan_once(scanner, config, state)
        return 0
    log.info("EyeHound scanner %s: waiting for BloodHound analyses", __version__)
    while True:
        try:
            due, as_of = scanner.due()
            if due:
                scan_once(scanner, config, state, as_of)
            else:
                # what an output did not take waits in /data/outbox: try again now, not at the next analysis
                Outputs(config.settings["outputs"], DATA_DIR).send([])
        except BloodHoundError as e:
            log.warning("BloodHound: %s", e)
        except Exception:
            log.exception("run failed")
        time.sleep(config.settings["poll_interval"])


if __name__ == "__main__":
    sys.exit(main())
