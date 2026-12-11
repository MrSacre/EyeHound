import calendar
import datetime
import hashlib
import json
import logging
import os
import ssl
import time
import urllib.request

from .remedies import remedy

log = logging.getLogger("eyehound.scanner")
SCHEMA_VERSION = 1
# events every output gets; item_present only with emit: all, item_gone only with gone: true
ALWAYS = {"item_appeared", "item_realert", "item_escalated", "run_metrics", "config_error"}
MAX_PENDING = 20000     # events kept per output while it is down, the oldest dropped first
CHUNK = {"http": 500, "webhook": 1}     # events per POST (a file takes the whole batch)
WARNED = set()          # outbox files of outputs no longer set, logged once
EVENT_TARGETS = 100     # targets listed in one event, target_count has the total (the report and the API list all)


def wanted(out, event):
    kind = event["event"]
    if kind == "item_present":
        return out.get("emit", "changes") == "all"
    if kind == "item_gone":
        return bool(out.get("gone"))
    return kind in ALWAYS


def flat(event):
    # the fields a webhook template can use: {rule_name}, {severity}, {text}, {environment}...
    rule = event.get("rule") or {}
    return {"event": event["event"], "rule_id": rule.get("id", ""), "rule_name": rule.get("name", ""),
            "severity": event.get("severity") or rule.get("severity", ""), "category": rule.get("category", ""),
            "text": event.get("text", ""), "environment": event.get("environment") or "", "key": event.get("key", ""),
            "principal": (event.get("principal") or {}).get("name") or "",
            "data_as_of": event.get("data_as_of") or "", "message": event.get("message", "")}


def env(out, key):
    name = out.get(key)
    return os.environ.get(name, "") if name else ""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # a redirect is an error: urllib would send the token to the new address and turn the POST into a GET (the
    # events lost while the answer says 200)
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post(url, body, headers, insecure=False, timeout=30):
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    with opener.open(req, timeout=timeout) as resp:
        return resp.status


def destination(out):
    # where an output sends: its waiting events are kept under this, so events kept for one address never go to
    # another one put in its place
    where = out.get("path") if out["type"] == "file" else (out.get("url") or env(out, "url_env"))
    return hashlib.sha256(f"{out['type']} {where}".encode()).hexdigest()[:12]


class Outputs:
    def __init__(self, outputs, data_dir):
        self.outputs, self.data_dir = outputs or [], data_dir

    def send(self, events):
        # each output on its own: one that fails keeps what it did not get in /data/outbox and gets it first at the
        # next check (events keep their time); the others still get the events. Waiting events belong to one
        # destination: an output whose address changed does not get them, they stay in the outbox (logged)
        failures, used = [], set()
        for out in self.outputs:
            name = f"{out['type']}-{destination(out)}.ndjson"
            used.add(name)
            path = os.path.join(self.data_dir, "outbox", name)
            pending = read_events(path)
            batch = pending + [e for e in events if wanted(out, e)]
            if not batch:
                continue
            size, done = CHUNK.get(out["type"], len(batch)), 0
            try:
                while done < len(batch):
                    getattr(self, "_" + out["type"])(out, batch[done:done + size])
                    done = min(done + size, len(batch))
            except Exception as e:      # an unreachable SIEM must not stop the scan
                # item_present comes again at the next run anyway
                left = [x for x in batch[done:] if x["event"] != "item_present"]
                dropped = max(0, len(left) - MAX_PENDING)
                write_events(path, left[dropped:])
                failures.append(f"{out['type']} output: {type(e).__name__}: {e}; {len(left) - dropped} events "
                                "kept, sent again at the next check" + (f", {dropped} oldest dropped" if dropped else ""))
                log.warning("output %s failed: %s (%d events kept)", out["type"], e, len(left) - dropped)
                continue
            if pending:
                os.remove(path)
                log.info("output %s: %d delayed events sent", out["type"], len(pending))
        box = os.path.join(self.data_dir, "outbox")
        left = [f for f in (os.listdir(box) if os.path.isdir(box) else []) if f.endswith(".ndjson") and f not in used
                and f not in WARNED]
        WARNED.update(left)
        if left:
            log.warning("events kept for outputs that are no longer set (or changed address) stay in %s: %s",
                        box, ", ".join(sorted(left)))
        return failures

    def _file(self, out, events):
        path = out["path"] if os.path.isabs(out["path"]) else os.path.join(self.data_dir, out["path"])
        with open(path, "a", encoding="utf-8") as f:
            for e in events:
                f.write(json.dumps(e, default=str) + "\n")

    def _http(self, out, events):
        # one POST per batch: NDJSON (XSIAM HTTP collector) or Splunk HEC ({"event": ...} per line)
        url = out.get("url") or env(out, "url_env")
        # HEC: the event's time in the envelope, else Splunk takes the ingestion time
        lines = [json.dumps({"time": epoch(e["time"]), "event": e, "sourcetype": "eyehound"} if out.get("format") == "hec"
                            else e, default=str) for e in events]
        headers = {"Content-Type": "text/plain"}
        token = env(out, "token_env")
        if token and out.get("format") == "hec" and not token.lower().startswith("splunk "):
            token = "Splunk " + token
        if token:
            headers[out.get("header") or "Authorization"] = token
        post(url, "\n".join(lines).encode(), headers, out.get("insecure", False))

    def _webhook(self, out, events):
        # one POST per event, {"text": ...}: what Slack, Mattermost and most chat / ticket tools accept
        url = out.get("url") or env(out, "url_env")
        template = out.get("template") or "[EyeHound] {severity} {rule_name}: {text} ({environment})"
        for e in events:
            if e["event"] == "run_metrics":
                continue
            text = template.format(**flat(e)) if e["event"] != "config_error" else f"[EyeHound] {e['message']}"
            post(url, json.dumps({"text": text}).encode(), {"Content-Type": "application/json"},
                 out.get("insecure", False))


def read_events(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_events(path, events):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, default=str) + "\n")
    os.replace(tmp, path)


def epoch(stamp):
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))


def library_object(obj):
    # an object as the library returns it (kind "user", "computer", "domain"...): a playbook can hand the alert's
    # principal straight to the EyeHound enrichment commands
    return {"name": obj.get("name"), "objectid": obj.get("objectid"), "kind": (obj.get("kind") or "").lower() or None,
            "tier_zero": bool(obj.get("tier_zero"))}


def item_fields(item, max_targets=None):
    # a finding in the published shape (events and /api/items): key, environment, text, principal, edge / targets
    out = {k: item[k] for k in ("key", "environment", "text") if k in item}
    principal = item.get("object") or item.get("source")
    if principal:
        out["principal"] = library_object(principal)
    if "edge" in item:
        targets = item.get("targets") or ([item["target"]] if item.get("target") else [])
        out.update(edge=item["edge"], targets=[library_object(t) for t in targets[:max_targets]],
                   target_count=item.get("target_count", len(targets)))
    # rules with exposure: true: the item's own severity and the figures it comes from (the report keeps the rest)
    if "severity" in item:
        out["severity"] = item["severity"]
    if "exposure" in item:
        out["exposure"] = {k: item["exposure"][k] for k in ("percent", "principals", "of", "partial") if k in item["exposure"]}
    return out


def event(kind, run, rule=None, item=None, **extra):
    # time: when the event was made (the SIEM's timestamp); data_as_of: the BloodHound analysis it comes from.
    # principal: the object to act on, whatever the rule (the account of a node rule, the holder of a path)
    e = {"schema_version": SCHEMA_VERSION, "event": kind,
         "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "data_as_of": run["data_as_of"]}
    if rule:
        e["rule"] = {k: rule.get(k) for k in ("id", "name", "category")}
        e["severity"] = rule.get("severity")      # the item's own one below when the exposure gave it
    if item:
        e.update(item_fields(item, EVENT_TARGETS))
        # one remediation: how to fix this edge when there is a line for it, else the rule's
        fix = remedy(rule or {}, item.get("edge")) or (rule or {}).get("remediation")
        if fix:
            e["remediation"] = fix
    e.update(extra)
    return e
