import datetime
import logging
import time

from eyehound import BloodHoundError, iso_date, quote

from . import __version__
from .exposure import Exposure, pieces, qualify, rows, fresh_session, SEVERITY_RANK
from .fresh import Freshness, NEWEST_AD
from .outputs import Outputs, event
from .rules import cypher_hash, render, items, group, excluded, version_ok, duration, edge_builtins, counts

log = logging.getLogger("eyehound.scanner")
FAILED_RETRIES = 2      # runs again on the same analysis when rules failed, one per poll_interval
# items whose domain / tenant could not be read from their name
UNKNOWN = "(unknown)"
# items whose domain BloodHound did not collect (known through a trust, a SID history, a foreign member...)
NOT_COLLECTED = "(not collected)"
# the `domain` of a Domain node's own children when it is not the Domain node's name
ALIASES = ("MATCH (d:Domain)-[:Contains]->(n) WHERE n.domain IS NOT NULL AND toUpper(n.domain) <> toUpper(d.name) "
           "RETURN DISTINCT d.name AS domain, n.domain AS alias")
# the exposure's own line in rule_runs / env_counts (curves); not a valid rule id, so no rule can take it
EXPOSURE = "(exposure)"


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Scanner:
    def __init__(self, client, config, state, data_dir, send=True, only=None):
        # send: events to the outputs (scan leaves them out); only: the rule ids to run (None: all)
        self.client, self.config, self.state, self.data_dir = client, config, state, data_dir
        self.send, self.only = send, only
        self.aliases = {}           # the objects' domain name -> the Domain node's name (domain_aliases)

    def data_as_of(self):
        status = self.client.get("/api/v2/datapipe/status")["data"]
        return iso_date(status.get("last_complete_analysis_at"))

    def due(self):
        # a run is due when BloodHound finished an analysis the scanner has not seen yet, or when rules failed on
        # the last one (twice at most: the rules that worked find no change, the failed ones get their result)
        as_of = self.data_as_of()
        if as_of is None:
            return False, None
        if as_of != self.state.last_data_as_of():
            return True, as_of
        return self.state.retry_failed(as_of, FAILED_RETRIES), as_of

    def collected(self):
        # the AD domains (names) and Entra tenants (id -> name) BloodHound collected; None, None when the route
        # does not answer (no filtering then)
        try:
            data = self.client.get("/api/v2/available-domains").get("data") or []
        except BloodHoundError as e:
            log.warning("domain list unknown: %s", e)
            return None, None
        data = [d for d in data if d.get("collected")]
        return ({str(d.get("name") or "").upper() for d in data if d.get("type") == "active-directory"},
                {str(d.get("id") or "").upper(): d.get("name") or d.get("id") for d in data if d.get("type") == "azure"})

    def domain_aliases(self):
        # some collectors (seen: RustHound-CE 2.5) give a domain's objects a `domain` and a name suffix that is not
        # the Domain node's name (its short name): {that name: the Domain node's name}. {} when the query fails
        try:
            r = self.client.post("/api/v2/graphs/cypher", {"query": ALIASES, "include_properties": False},
                                 allow_404=True)
        except BloodHoundError as e:
            log.warning("domain aliases unknown: %s", e)
            return {}
        out = {}
        for row in rows(((r or {}).get("data") or {}).get("literals")):
            alias, name = str(row.get("alias") or "").upper(), str(row.get("domain") or "").upper()
            if alias and name in self.domains and alias not in self.domains:
                out[alias] = name
        return out

    def place(self, item):
        # the item's environment, if BloodHound collected it: for an edge the target's, else the holder's. An AD
        # object's domain comes from its name; an Entra object's tenant from its tenant id (its name ends with a UPN
        # suffix or a tenant's short name: one tenant became three environments on the sample)
        if self.domains is None:
            return item.get("environment")
        for e in [item[k] for k in ("target", "source", "object") if item.get(k)]:
            if str(e.get("kind") or "").startswith("AZ"):
                env = self.tenants.get(self._tenant_of(e) or "")
                if env is None and len(self.tenants) == 1 and not self._tenant_of(e):
                    env = next(iter(self.tenants.values()))       # no tenant id (resource groups...): the only one
            else:
                env = self._domain_of(e)
                env = self.aliases.get(env, env)
                env = env if env in self.domains else None
            if env:
                return env
        return NOT_COLLECTED

    def _tenant_of(self, obj):
        # the tenant id of an Entra object: its own id for a tenant, after the @ for a role, else read from the graph
        oid = str(obj.get("objectid") or "").upper()
        if obj.get("kind") == "AZTenant":
            return oid
        if "@" in oid:
            return oid.rsplit("@", 1)[1]
        return self.tenant_ids.get(oid)

    def fetch_tenant_ids(self, found):
        # with several tenants, the tenant id of the run's Entra objects (rules run without properties): one query
        # per 500 objects, cached for the run. With one tenant there is nothing to ask
        if not self.tenants or len(self.tenants) == 1:
            return
        ids = sorted({str(e.get("objectid")).upper() for item in found.values()
                      for e in [item[k] for k in ("target", "source", "object") if item.get(k)]
                      if str(e.get("kind") or "").startswith("AZ") and e.get("objectid") and "@" not in e["objectid"]
                      and e.get("kind") != "AZTenant"} - set(self.tenant_ids))
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            try:
                graph = self.client.cypher("MATCH (n:AZBase) WHERE n.objectid IN [" + ", ".join(quote(x) for x in chunk)
                                           + "] RETURN n", include_properties=True)
            except BloodHoundError as e:
                log.warning("tenant of %d Entra objects unknown: %s", len(chunk), e)
                continue
            for n in (graph.get("nodes") or {}).values():
                props = n.get("properties") or {}
                if props.get("tenantid"):
                    self.tenant_ids[str(n.get("objectId") or props.get("objectid")).upper()] = props["tenantid"].upper()
            self.tenant_ids.update({x: None for x in chunk if x not in self.tenant_ids})

    def _domain_of(self, obj):
        name = str(obj.get("name") or "")
        if obj.get("kind") == "Domain":
            return name.upper()
        if "@" in name:
            return name.rsplit("@", 1)[1].upper()
        if obj.get("kind") == "Computer" and "." in name:
            return name.split(".", 1)[1].upper()
        return None

    def newest_objects(self):
        # {domain: newest lastseen of its users, computers and groups} (its last collection), and the same for each
        # Entra tenant id when there are tenants; {} when unknown
        queries = [NEWEST_AD]
        if self.tenants:
            queries.append("MATCH (n) WHERE n:AZUser OR n:AZGroup OR n:AZServicePrincipal OR n:AZApp "
                           "RETURN n.tenantid AS environment, max(n.lastseen) AS newest")
        out = {}
        for query in queries:
            try:
                r = self.client.post("/api/v2/graphs/cypher", {"query": query, "include_properties": False},
                                     allow_404=True)
            except BloodHoundError as e:
                log.warning("collection dates unknown: %s", e)
                continue
            for row in rows(((r or {}).get("data") or {}).get("literals")):
                if row.get("environment") and row.get("newest"):
                    out[str(row["environment"]).upper()] = row["newest"]
        return out

    def collection_quality(self):
        # how much of each collected AD domain BloodHound could read on the computers themselves, from its own data
        # quality stats (computed at each analysis): {domain: {"local_groups", "sessions": share of its computers,
        # "computers", "as_of"}}. Low local groups: AdminTo / CanRDP... are missing and the exposure is a floor
        try:
            data = self.client.get("/api/v2/available-domains").get("data") or []
        except BloodHoundError as e:
            log.warning("collection quality unknown: %s", e)
            return {}
        out = {}
        for d in data:
            if d.get("type") != "active-directory" or not d.get("collected") or not d.get("id"):
                continue
            try:
                rows = self.client.get(f"/api/v2/ad-domains/{d['id']}/data-quality-stats", allow_404=True,
                                       limit=1, sort_by="-created_at")
            except BloodHoundError as e:
                log.warning("collection quality of %s unknown: %s", d.get("name"), e)
                continue
            last = ((rows or {}).get("data") or [None])[0]
            if last and last.get("local_group_completeness") is not None:
                out[str(d.get("name") or "").upper()] = {
                    "local_groups": round(last["local_group_completeness"], 4),
                    "sessions": round(last.get("session_completeness") or 0, 4),
                    "computers": last.get("computers"), "as_of": iso_date(last.get("created_at"))}
        return out

    def stale_domains(self, days, newest):
        # collected domains whose newest object was seen more than `days` days ago: no longer collected. A warning in
        # the logs, the report and run_metrics, not an alert. {domain: {"last_collected", "days"}}
        if not days:
            return {}
        latest = {}
        for env, stamp in newest.items():
            env, last = self.aliases.get(env, env), iso_date(stamp)
            if last and (env not in latest or last > latest[env]):
                latest[env] = last
        out = {}
        tenant_ids = {str(t).upper() for t in (self.tenants or {})}
        for env, last in latest.items():
            if env in tenant_ids or (self.domains is not None and env not in self.domains):
                continue
            age = int(_age(last) // 86400)
            if age > days:
                out[env] = {"last_collected": last, "days": age}
                log.warning("domain %s: last collected %s, %d days ago", env, last, age)
        return out

    def bloodhound_version(self):
        try:
            return (self.client.get("/api/version")["data"] or {}).get("server_version")
        except BloodHoundError as e:
            log.warning("BloodHound version unknown: %s", e)
            return None

    def run(self, data_as_of=None):
        used_files = self.config.load()
        settings, rules = self.config.settings, self.config.rules
        if self.only:
            rules = {rid: r for rid, r in rules.items() if rid in self.only}
        first_install = not self.state.has_runs()
        version = self.bloodhound_version()
        data_as_of = data_as_of or self.data_as_of()
        run = {"id": self.state.start_run(now(), data_as_of, __version__, version, self.config.error),
               "data_as_of": data_as_of}
        log.info("run %s: data as of %s, %d rules%s", run["id"], data_as_of, len(rules),
                 "" if used_files else " (config error, last good config kept)")
        events = []
        if self.config.error:
            events.append(event("config_error", run, message="config refused, last good config kept: "
                                + "; ".join(self.config.error)))
        known = self.state.known_rules()
        seen = self.state.seen_rules()
        self.domains, self.tenants = self.collected()
        self.aliases = self.domain_aliases() if self.domains else {}
        newest = self.newest_objects()
        self.stale = self.stale_domains(settings["stale_domain_days"], newest)
        self.quality = self.collection_quality()
        self.fresh = Freshness(self.client, settings["freshness_days"], newest)
        self.tenant_ids = {}
        self.changes = {}
        self.paths = None
        self.forests = {}           # environment -> its forest's environments (exposure.scope: forest)
        self.pending = {}
        self.saves = []             # the rules' new state, written once their events are sent or in the outbox
        present, builtins = {}, {}
        summary = {}
        for rid in sorted(rules):
            summary[rid] = self._rule(run, rules[rid], known.get(rid), rid not in seen and not first_install,
                                      version, present, builtins, settings, events)
        # the rules with exposure: true waited for the walk, which needs all their holders
        self.exposure = self._exposure(run, settings, builtins, events)
        self.paths = self._template_chains(summary, self.paths)
        freshness = {"days": settings["freshness_days"], "on": self.fresh.on, "left_out": self.fresh.left_out,
                     "walk_left_out": (self.exposure or {}).get("stale_left_out", 0)}
        # the exposure per domain only: the per holder figures are in the items, the walk's own counters in the logs
        exposure = {k: self.exposure[k] for k in ("by_environment", "partial", "error") if k in self.exposure} \
            if self.exposure else None
        events.append(event("run_metrics", run, rules=summary, exposure=exposure, stale_domains=self.stale,
                            freshness=freshness, collection=self.quality,
                            config_error=self.config.error, warnings=self.config.warnings))
        failures = Outputs(settings["outputs"], self.data_dir).send(events) if self.send else []
        # a run stopped before this line (container restarted) left the state as it was: the next run finds the same
        # changes and sends them, instead of knowing items whose item_appeared never left
        for args in self.saves:
            self.state.save_rule(*args)
        self.state.end_run(run["id"], now(), "done" if not failures else "done, output failed")
        return run, summary, events, failures

    def _rule(self, run, rule, meta, new_rule, version, present, builtins, settings, events):
        rid = rule["id"]

        def record(status, reason=None, **kw):
            self.state.rule_run(run["id"], rid, status, reason, **{k: v for k, v in kw.items()
                                                                   if k not in ("by_environment", "stale")})
            out = {"status": status, "reason": reason, **{k: v for k, v in kw.items() if k != "duration"}}
            if kw.get("duration") is not None:
                out["seconds"] = round(kw["duration"], 1)
                log.debug("rule %s: %s, %s items, %.1f s", rid, status, kw.get("count"), kw["duration"])
            return out

        if not rule.get("enabled", True):
            return record("disabled", "category disabled" if rule.get("disabled_by") == "category" else None)
        if new_rule and settings["new_rules"] == "disabled" and not rule.get("enabled_by_user") \
                and rule["origin"] != "user":
            return record("disabled", "new rule, new_rules: disabled")
        try:
            missing = self._missing(rule, version, present)
        except BloodHoundError as e:
            return record("failed", f"dependency check: {e}")
        if missing:
            return record("skipped", missing)
        started = time.monotonic()
        max_items = rule.get("max_items") or settings["max_items"]
        try:
            edge_builtins(self.client, rule["cypher"], builtins)
            if "fresh_session" in rule["cypher"] and "fresh_session" not in builtins:
                builtins["fresh_session"] = fresh_session(self.client, settings["exposure"]["session_max_age"])
            if "fresh_node" in rule["cypher"] and "fresh_node" not in builtins:
                builtins["fresh_node"] = self.fresh.node_condition(self._checked_envs())
        except BloodHoundError as e:
            return record("failed", str(e), duration=time.monotonic() - started)
        if rule.get("items") == "counts":
            return self._counts(run, rule, meta, builtins, max_items, settings, record, started)
        try:
            # no properties: the answers stay small (100,000 users with their properties would be hundreds of MB)
            graph = self.client.cypher(render(rule, dict(builtins, max_items=max_items)), include_properties=False,
                                       timeout=settings["rule_timeout"])
        except BloodHoundError as e:
            return record("failed", str(e), duration=time.monotonic() - started)
        found = items(rule, graph)
        stale = 0
        if self.fresh.on and found:
            # what was not seen in the last collections of its domain is gone from AD: left out (fresh.py)
            try:
                gone_from_ad = self.fresh.stale_items(found)
            except BloodHoundError as e:
                log.warning("rule %s: freshness not checked, every item kept: %s", rid, e)
                gone_from_ad = set()
            for key in gone_from_ad:
                del found[key]
            stale = len(gone_from_ad)
            if stale:
                self.fresh.left_out[rid] = stale
        # every holder counts in the exposure, excluded or not: an exclusion stops an alert, the path is still there
        holders = {i["source"]["objectid"] for i in found.values() if i.get("source") and i["source"].get("objectid")}
        self.fetch_tenant_ids(found)
        for item in found.values():
            env = self.place(item)
            if env != item.get("environment"):
                item["named_domain"], item["environment"] = item.get("environment"), env
        raw = len(graph.get("nodes") or {}) if rule.get("items", "nodes") == "nodes" else len(graph.get("edges") or [])
        truncated = raw >= max_items
        today = now()[:10]
        current, skipped = {}, 0
        for key, item in found.items():
            if excluded(item, rule.get("exclude"), today):
                skipped += 1
            else:
                current[key] = item
        if rule.get("group") == "holder":
            # exclusions above work on the edges (a target, an edge key), these on the groups (a holder, a group key)
            grouped, current = group(current), {}
            for key, item in grouped.items():
                if excluded(item, rule.get("exclude"), today):
                    skipped += 1
                else:
                    current[key] = item
        h = cypher_hash(rule)
        took = time.monotonic() - started
        by_env = {}
        for item in current.values():
            env = item.get("environment") or UNKNOWN
            by_env[env] = by_env.get(env, 0) + 1
        self.state.env_counts(run["id"], rid, by_env)
        baseline = meta is None or meta["hash"] != h
        old = {} if baseline else self.state.items(rid)
        appeared = [k for k in current if k not in old]
        gone = [k for k in old if k not in current]
        kept = {}
        if truncated:
            # a cut answer is not the whole list: what is missing from it may only be past the cut, so it is kept as
            # it was instead of being sent as gone (and counted as fixed in the report)
            kept = {k: old[k]["item"] for k in gone}
            gone = []
        done = {"rule": rule, "baseline": baseline, "current": current, "old": old, "hash": h, "appeared": appeared,
                "gone": gone, "holders": holders, "kept": kept}
        if rule.get("exposure") and settings["exposure"]["enabled"]:
            self.pending[rid] = done                # events and state after the exposure walk
        else:
            self._finish(run, done, events)
        if baseline:
            # first run of this rule (or its cypher changed): it becomes the reference, nothing is sent
            reason = "new rule" if meta is None else "cypher changed"
            return record("baseline", reason, count=len(current), excluded=skipped, truncated=truncated,
                          by_environment=by_env, duration=took,
                          **({"stale": stale} if stale else {}))
        return record("ok", count=len(current), appeared=len(appeared), gone=len(gone), excluded=skipped,
                      truncated=truncated, by_environment=by_env, duration=took,
                      **({"stale": stale} if stale else {}))

    def _finish(self, run, done, events):
        # the events of one rule's run and its new state
        rule, current, old = done["rule"], done["current"], done["old"]
        rid = rule["id"]
        if done["baseline"]:
            self.saves.append((run["id"], rid, done["hash"], current, now(), set()))
            return
        sent = set()
        if rule.get("kind", "alert") == "alert":
            for k in done["appeared"]:
                events.append(event("item_appeared", run, rule, current[k], first_seen=now()))
                sent.add(k)
            realert = duration(rule["realert_after"]) if rule.get("realert_after") else None
            for k in current:
                if k in old:
                    last = old[k]["last_sent"]
                    # both severities from a measured exposure: a run that fell back on the rule's severity
                    # (walk too long, failed) must not escalate, nor the next one coming back
                    before = old[k]["item"].get("severity") if old[k]["item"].get("exposure") else None
                    after = current[k].get("severity") if current[k].get("exposure") else None
                    if before and after and SEVERITY_RANK.get(after, 0) > SEVERITY_RANK.get(before, 0):
                        # same item, higher severity (its exposure grew): sent again, only upwards
                        events.append(event("item_escalated", run, rule, current[k], first_seen=old[k]["first_seen"],
                                            previous_severity=before))
                        sent.add(k)
                    elif realert and last and _age(last) >= realert:
                        events.append(event("item_realert", run, rule, current[k], first_seen=old[k]["first_seen"]))
                        sent.add(k)
                    events.append(event("item_present", run, rule, current[k], first_seen=old[k]["first_seen"]))
            for k in done["gone"]:
                events.append(event("item_gone", run, rule, old[k]["item"], first_seen=old[k]["first_seen"]))
        self.saves.append((run["id"], rid, done["hash"], {**done.get("kept", {}), **current}, now(), sent))
        self.changes[rid] = {"appeared": [current[k] for k in done["appeared"]],
                             "gone": [old[k]["item"] for k in done["gone"]]}

    def _checked_envs(self):
        # the domains (as their objects name them) and tenant ids BloodHound collected; None when unknown (all)
        if self.domains is None:
            return None
        return {e for e in self.fresh.cut if self.aliases.get(e, e) in self.domains or e in (self.tenants or {})}

    def _env_name(self, value):
        # a domain or a tenant id as BloodHound stores it -> the environment name the items use
        value = str(value or "").upper()
        return (self.tenants or {}).get(value) or self.aliases.get(value, value)

    def _template_chains(self, summary, paths):
        # for the report's graphs: what a certificate template found by a rule leads to (its CAs, NTAuth, the domain),
        # the chain BloodHound's own ESC edges use. A failure only costs the graph its chain
        paths = paths or {"holders": {}, "nodes": {}}
        templates = set()
        for rid in summary:
            for v in self.state.items(rid).values():
                item = v["item"]
                for t in item.get("targets") or ([item["target"]] if item.get("target") else []):
                    if t.get("kind") == "CertTemplate" and t.get("objectid"):
                        templates.add(t["objectid"])
        if not templates:
            return paths
        found = {}
        try:
            for chunk in pieces(sorted(templates)):
                graph = self.client.cypher(
                    f"MATCH p=(c:CertTemplate)-[:PublishedTo]->(:EnterpriseCA)-[:TrustedForNTAuth]->(:NTAuthStore)"
                    f"-[:NTAuthStoreFor]->(:Domain) WHERE c.objectid IN [{chunk}] RETURN p", include_properties=False)
                nodes = graph.get("nodes") or {}
                for key, n in nodes.items():
                    paths["nodes"][n.get("objectId")] = {"name": n.get("label"), "kind": n.get("kind"),
                                                         "tier_zero": n.get("isTierZero")}
                for e in graph.get("edges") or []:
                    a, b = nodes.get(str(e.get("source"))), nodes.get(str(e.get("target")))
                    step = [b.get("objectId"), e.get("kind") or e.get("label")] if a and b else None
                    if step and step not in found.setdefault(a.get("objectId"), []):
                        found[a.get("objectId")].append(step)
        except BloodHoundError as e:
            log.warning("certificate template chains for the report: %s", e)
        paths["after"] = found
        return paths

    def _exposure(self, run, settings, builtins, events):
        # one walk for every holder of the rules with exposure: true, then their items get figures and a severity
        if not self.pending:
            return None
        conf = settings["exposure"]
        holders = set().union(*(done["holders"] for done in self.pending.values()))
        result = None
        if holders:
            try:
                edge_builtins(self.client, "{{traversable_edges}}", builtins)
                result = Exposure(self.client, conf, builtins["traversable_edges"], self._env_name,
                                  settings["rule_timeout"], self.fresh).measure(holders)
                self.paths = result.pop("paths", None)        # the report's graphs, not in run_metrics (too big)
            except BloodHoundError as e:
                log.warning("exposure failed: %s", e)
                result = {"error": str(e)}
        self.forests = self.forests_of() if conf["scope"] == "forest" and result and "holders" in result else {}
        if self.forests and result:
            result["forests"] = sorted(sorted(f) for f in set(self.forests.values()))
        for done in self.pending.values():
            for item in done["current"].values():
                self._qualify(item, done["rule"], result, conf)
            self._finish(run, done, events)
        if result and "by_environment" in result:
            by_env = {env: v["principals"] for env, v in result["by_environment"].items()}
            self.state.env_counts(run["id"], EXPOSURE, by_env)
            self.state.rule_run(run["id"], EXPOSURE, "ok", None, count=sum(by_env.values()),
                                truncated=result["partial"], duration=result["seconds"])
            log.info("exposure: %d principals with a path into Tier Zero, %d holders, %s walk, %d hops, %d pairs, "
                     "%d old sessions left out, %.1f s%s", sum(by_env.values()), len(holders), result["mode"],
                     result["hops"], result["pairs"], result["sessions_left_out"], result["seconds"],
                     " (partial)" if result["partial"] else "")
        return result

    def forests_of(self):
        # environment -> the environments of its forest (SameForestTrust, both ways, followed to the end), for the
        # domains in a forest of several; a failure keeps every domain its own scope
        try:
            r = self.client.post("/api/v2/graphs/cypher", {
                "query": "MATCH (a:Domain)-[:SameForestTrust]-(b:Domain) RETURN a.name AS a, b.name AS b",
                "include_properties": False}, allow_404=True)
            found = rows(((r or {}).get("data") or {}).get("literals"))
        except BloodHoundError as e:
            log.warning("forests unknown, the exposure is per domain this run: %s", e)
            return {}
        links = {}
        for row in found:
            a, b = self._env_name(str(row.get("a") or "")), self._env_name(str(row.get("b") or ""))
            if a and b:
                links.setdefault(a, set()).add(b)
                links.setdefault(b, set()).add(a)
        out = {}
        for start in links:
            if start in out:
                continue
            members, todo = set(), [start]
            while todo:
                d = todo.pop()
                if d not in members:
                    members.add(d)
                    todo += links.get(d, ())
            for d in members:
                out[d] = frozenset(members)
        return out

    def _qualify(self, item, rule, result, conf):
        # the item's exposure in its own environment and the severity it gives; the rule's severity when unknown
        holder = (item.get("source") or {}).get("objectid")
        env = item.get("environment")
        fig = ((result or {}).get("holders") or {}).get(holder)
        forests = self.forests
        scope = forests.get(env) or {env}                    # its forest (exposure.scope: forest) or its domain
        by_env = (result or {}).get("by_environment") or {}
        total = sum((by_env.get(e) or {}).get("of") or 0 for e in scope)
        item.pop("exposure", None)
        if fig is None or not total:
            if not result:
                why = "no exposure measured"
            elif result.get("error"):
                why = "exposure failed"
            elif result.get("mode") == "plain":
                why = f"exposure per holder not measured (walk over {conf['timeout']} s)"
            else:
                why = f"no exposure for {env}"
            item["severity"], item["severity_reason"] = rule["severity"], f"rule severity ({why})"
            return
        n = sum(fig["by_environment"].get(e, 0) for e in scope)
        where = env if len(scope) == 1 else f"the forest of {env}"
        others = {e: c for e, c in fig["by_environment"].items() if e not in scope and c}
        reached_from_others = not n and bool(others)
        if reached_from_others:
            # nobody of its own domain (forest) reaches it, only accounts of other ones (a group of another forest's
            # users): the share of those domains (their forests), else its 0 % hides them
            n = sum(others.values())
            counted = set().union(*(forests.get(e) or {e} for e in others))
            total = sum((by_env.get(e) or {}).get("of") or 0 for e in counted) or n
            where = ", ".join(sorted(others))
        percent = 100 * n / total
        item["exposure"] = {"principals": n, "of": total, "percent": round(percent, 2),
                            "all_domains": sum(fig["by_environment"].values()),
                            "direct_controllers": fig["direct_controllers"], "partial": result["partial"]}
        if reached_from_others:
            item["exposure"]["from"] = sorted(others)
        elif len(scope) > 1:
            item["exposure"]["forest"] = sorted(scope)
        item["severity"] = qualify(percent, conf)
        item["severity_reason"] = (f"exposure {percent:.2f} % ({n} / {total} enabled users and computers outside "
                                   f"Tier Zero of {where})" + ("; minimum for a path into Tier Zero"
                                                                if percent < conf["moderate"] else ""))

    def _counts(self, run, rule, meta, builtins, max_items, settings, record, started):
        # a posture rule that counts per domain: exact figures for the curves, no cap, nothing stored per object
        rid = rule["id"]
        try:
            edge_builtins(self.client, rule["cypher"], builtins)
            answer = self.client.post("/api/v2/graphs/cypher", {"query": render(rule, dict(builtins, max_items=max_items)),
                                                                "include_properties": False},
                                      allow_404=True, timeout=settings["rule_timeout"])
        except BloodHoundError as e:
            return record("failed", str(e), duration=time.monotonic() - started)
        by_env = {}
        for env, n in counts(((answer or {}).get("data") or {}).get("literals")).items():
            env = str(env).upper() if env else UNKNOWN
            if self.tenants and env in self.tenants:
                env = self.tenants[env]       # an Entra rule counts per tenant id: the tenant's name
            else:
                env = self.aliases.get(env, env)
                if self.domains is not None and env != UNKNOWN and env not in self.domains:
                    env = NOT_COLLECTED
            by_env[env] = by_env.get(env, 0) + n
        by_env = {env: n for env, n in by_env.items() if n}
        self.state.env_counts(run["id"], rid, by_env)
        h = cypher_hash(rule)
        self.saves.append((run["id"], rid, h, {}, now(), set()))
        status = "baseline" if meta is None or meta["hash"] != h else "ok"
        reason = None if status == "ok" else ("new rule" if meta is None else "cypher changed")
        return record(status, reason, count=sum(by_env.values()), by_environment=by_env,
                      duration=time.monotonic() - started)

    def _missing(self, rule, version, present):
        # what the rule needs and the graph does not have (None when all is there); cached for the run
        requires = rule.get("requires") or {}
        if requires.get("bloodhound") and not version_ok(requires["bloodhound"], version):
            return f"needs BloodHound {requires['bloodhound']}, this one is {version or 'unknown'}"
        for kind in requires.get("kinds") or []:
            if ("node", kind) not in present:
                present[("node", kind)] = bool(self.client.cypher(f"MATCH (n:{kind}) RETURN n LIMIT 1",
                                                                  include_properties=False)["nodes"])
            if not present[("node", kind)]:
                return f"no {kind} in the graph"
        for kind in requires.get("edges") or []:
            if ("edge", kind) not in present:
                present[("edge", kind)] = bool(self.client.cypher(f"MATCH p=()-[:{kind}]->() RETURN p LIMIT 1",
                                                                  include_properties=False)["edges"])
            if not present[("edge", kind)]:
                return f"no {kind} edge in the graph"
        return None


def _age(stamp):
    then = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return (datetime.datetime.now(datetime.timezone.utc) - then).total_seconds()
