import calendar
import time

from eyehound import quote

from .rules import counts, environment

# The exposure (scanner/REFERENCE.md, "Exposure and severity of the attack paths"): the enabled users and computers
# outside Tier Zero with an attack path to a holder (the principal of an item of a rule with exposure: true). One walk
# per run, backwards from every holder, one query per hop and per 1,000 nodes returning (n, m) pairs; each node
# carries the set of holders it reaches (a bit mask), propagated in Python, and goes back in the queue when its set
# grows. The walk stops at Tier Zero nodes and never expands a large default group (Domain Users...): its whole domain
# counts instead. Sessions (HasSession) count when seen within session_max_age days of the newest session of their
# computer's domain (0: every session); a disabled user's session never counts. Freshness is filtered in Python on the
# returned lastseen, never in the WHERE (dozens of times slower on a large AD).
CHUNK = 1000
PRINCIPALS = "(n:User OR n:Computer OR n:AZUser)"
DEFAULT_GROUPS = ("-S-1-1-0", "-S-1-5-11", "-S-1-5-32-545", "-S-1-5-32-546", "-S-1-5-7", "-513", "-515")
SEVERITY_RANK = {"info": 0, "low": 1, "moderate": 2, "high": 3, "critical": 4}


def is_default(oid):
    return oid.upper().endswith(DEFAULT_GROUPS)


def pieces(ids):
    ids = list(ids)
    for i in range(0, len(ids), CHUNK):
        yield ", ".join(quote(x) for x in ids[i:i + CHUNK])


def rows(literals):
    # multi-column literals come back as flat key / value cells, one row after the other
    out, row = [], {}
    for cell in literals or []:
        if cell.get("key") in row:
            out.append(row)
            row = {}
        row[cell.get("key")] = cell.get("value")
    if row:
        out.append(row)
    return out


def days_before(stamp, days):
    # "2026-11-30T05:10:02.42Z", 7 -> "2026-11-23T05:10:02" (lastseen values compare as text)
    t = calendar.timegm(time.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S")) - days * 86400
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t))


def fresh_session(client, days):
    # the {{fresh_session}} of rules: a condition on the computer s and its HasSession edge r, true when the session
    # was seen in the `days` days before the newest session of s's domain (each domain its own window, like the
    # exposure walk: a domain collected long ago must not keep old sessions of the others). Plain comparisons only:
    # BloodHound's Cypher filter rewrites indexing. "true" with days 0 or no session at all
    if not days:
        return "true"
    r = client.post("/api/v2/graphs/cypher", {"query": "MATCH (c:Computer)-[r:HasSession]->() RETURN c.domain AS "
                                              "environment, max(r.lastseen) AS newest", "include_properties": False},
                    allow_404=True)
    found = [(row["environment"], days_before(row["newest"], days))
             for row in rows(((r or {}).get("data") or {}).get("literals")) if row.get("newest") and row.get("environment")]
    if not found:
        return "true"
    return "(" + " OR ".join(f"(s.domain = {quote(env)} AND toString(r.lastseen) >= {quote(cut)})"
                             for env, cut in sorted(found)) + ")"


def qualify(percent, conf):
    # the severity of an item from its exposure: the scale of eyehound.yaml, never under its minimum
    if percent >= conf["critical"]:
        return "critical"
    if percent >= conf["high"]:
        return "high"
    if percent >= conf["moderate"]:
        return "moderate"
    return conf["minimum"]


ROOT = "(tier zero)"


def dominators(holders, succ, exposed):
    # the dominator tree of "reaches a holder" (Cooper, Harvey, Kennedy, on the reversed graph from ROOT, which
    # points to every holder): X dominates P when every attack path from P into Tier Zero goes through X, so cutting
    # X's rights (or its sessions) cuts P. Returns the top-level dominators, biggest first, and per node the exposed
    # principals in its subtree. Top-level subtrees are disjoint: their counts add up
    succ = {n: dict(t) for n, t in succ.items()}
    for h in holders:
        succ.setdefault(h, {})[ROOT] = "holder"
    children_r = {ROOT: sorted(holders)}
    for n, targets in succ.items():
        for m in targets:
            if m != ROOT:
                children_r.setdefault(m, []).append(n)
    order, done, stack = [], {ROOT}, [(ROOT, iter(children_r[ROOT]))]
    while stack:                                           # post-order DFS, then reversed
        x, it = stack[-1]
        for y in it:
            if y not in done:
                done.add(y)
                stack.append((y, iter(children_r.get(y, ()))))
                break
        else:
            order.append(x)
            stack.pop()
    order.reverse()
    index = {x: i for i, x in enumerate(order)}
    idom = {ROOT: ROOT}

    def intersect(a, b):
        while a != b:
            while index[a] > index[b]:
                a = idom[a]
            while index[b] > index[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for x in order[1:]:
            ps = [p for p in succ.get(x, ()) if p in idom]   # x's predecessors in the reversed graph
            if not ps:
                continue
            d = ps[0]
            for p in ps[1:]:
                d = intersect(p, d)
            if idom.get(x) != d:
                idom[x], changed = d, True
    below = {}
    for x in reversed(order):
        if x == ROOT:
            continue
        below[x] = below.get(x, 0) + exposed.get(x, 0)
        if idom[x] != ROOT:
            below[idom[x]] = below.get(idom[x], 0) + below[x]
    top = sorted((x for x in order[1:] if idom[x] == ROOT), key=lambda x: (-below[x], x))
    return top, below


class Exposure:
    def __init__(self, client, conf, edges, env_name, timeout=600, fresh=None):
        # env_name: a domain / tenant id as BloodHound stores it -> the scanner's environment name; fresh: the run's
        # Freshness (fresh.py), what was not seen recently is left out of the walk and of the counts
        self.client, self.conf, self.env_name, self.timeout = client, conf, env_name, timeout
        self.fresh = fresh if fresh is not None and fresh.on else None
        self.stale_left_out = 0
        self.other = "|".join(e for e in edges if e != "HasSession")
        self.sessions = "HasSession" in edges
        self.queries = self.pairs_returned = self.sessions_left_out = 0
        self.edges = {}             # n -> {m: edge kind}: every attack path edge the walk met, for the top fixes
        self.default_env = {}       # large default groups the walk reached -> their environment

    def literals(self, query):
        r = self.client.post("/api/v2/graphs/cypher", {"query": query, "include_properties": False},
                             allow_404=True, timeout=self.timeout)
        return ((r or {}).get("data") or {}).get("literals") or []

    def values(self, query):
        return [cell.get("value") for cell in self.literals(query)]

    def totals(self):
        # the denominator: enabled users and computers (and Entra users) outside Tier Zero, per environment. A node
        # without "enabled" is a stub (a SID known only by reference), not an account
        out = {}
        where = f"MATCH (n) WHERE {PRINCIPALS} AND NOT n:Tag_Tier_Zero AND n.enabled = true "
        if self.fresh:
            # counted per day of lastseen, the days before the domain's cutoff left out (a day's precision)
            found = {}
            for row in rows(self.literals(where + "RETURN coalesce(n.domain, n.tenantid) AS environment, "
                                          "left(toString(n.lastseen), 10) AS day, count(n) AS count")):
                env, day = row.get("environment"), row.get("day")
                cut = self.fresh.cutoff(env)
                if env and (not cut or not day or day >= cut[:10]):
                    found[env] = found.get(env, 0) + int(row.get("count") or 0)
        else:
            found = counts(self.literals(where + "RETURN coalesce(n.domain, n.tenantid) AS environment, count(n) AS count"))
        for env, n in found.items():
            if env:
                out[self.env_name(env)] = out.get(self.env_name(env), 0) + n
        return out

    def session_cutoffs(self):
        # per domain: sessions seen before this are left out ({} with session_max_age 0: every session counts)
        days = self.conf["session_max_age"]
        if not days or not self.sessions:
            return {}
        newest = {r.get("environment"): r.get("newest") for r in rows(self.literals(
            "MATCH (c:Computer)-[r:HasSession]->() RETURN c.domain AS environment, max(r.lastseen) AS newest"))}
        return {str(env or "").upper(): days_before(stamp, days) for env, stamp in newest.items() if stamp}

    def pairs(self, ids, cutoffs):
        # every attack path edge n -> m into ids, n outside Tier Zero: [(n, m, n's domain)]
        out = []
        for chunk in pieces(ids):
            dates = (' + "|" + coalesce(toString(r.lastseen), "") + "|" + coalesce(toString(n.lastseen), "") + "|" '
                     '+ coalesce(m.domain, m.tenantid, "")') if self.fresh else ""
            found = self.values(f"MATCH (n)-[r:{self.other}]->(m) WHERE m.objectid IN [{chunk}] AND NOT n:Tag_Tier_Zero "
                                'RETURN n.objectid + "|" + m.objectid + "|" + coalesce(n.domain, n.tenantid, "") + "|" '
                                f"+ type(r){dates} AS v")
            self.queries += 1
            if self.fresh:
                found = self.fresh_only(found)
            for v in found:
                n, m, dom, kind = v.split("|")[:4]
                self.edges.setdefault(n, {})[m] = kind
                out.append((n, m, dom))
            if self.sessions:
                found = self.values(f"MATCH (n)-[r:HasSession]->(m) WHERE m.objectid IN [{chunk}] AND NOT n:Tag_Tier_Zero "
                                    "AND coalesce(m.enabled, true) = true "
                                    'RETURN n.objectid + "|" + m.objectid + "|" + coalesce(n.domain, "") + "|" '
                                    "+ toString(r.lastseen) AS v")
                self.queries += 1
                for v in found:
                    n, m, dom, seen = v.split("|", 3)
                    cutoff = cutoffs.get(dom.upper()) or (min(cutoffs.values()) if cutoffs else None)
                    if cutoff and seen < cutoff:
                        self.sessions_left_out += 1
                        continue
                    self.edges.setdefault(n, {})[m] = "HasSession"
                    out.append((n, m, dom))
        self.pairs_returned += len(out)
        return out

    def fresh_only(self, found):
        # the pairs whose node n and edge are still fresh (fresh.py); the computers behind local rights read first
        parsed = [v.split("|", 6) for v in found]
        self.fresh.load_local([p[1] for p in parsed if p[3] in self.fresh.on_computer])
        out = []
        for n, m, dom, kind, seen_r, seen_n, m_dom in parsed:
            if self.fresh.node_ok(dom, seen_n) and self.fresh.edge_ok(kind, seen_r, dom, m_dom, m):
                out.append("|".join((n, m, dom, kind)))
            else:
                self.stale_left_out += 1
        return out

    def principals(self, ids):
        # {objectid: environment} of the enabled users and computers outside Tier Zero among ids (fresh ones only)
        out = {}
        seen = ' + "|" + coalesce(toString(n.lastseen), "")' if self.fresh else ""
        for chunk in pieces(ids):
            for v in self.values(f"MATCH (n) WHERE n.objectid IN [{chunk}] AND {PRINCIPALS} AND NOT n:Tag_Tier_Zero "
                                 f'AND n.enabled = true RETURN n.objectid + "|" + coalesce(n.domain, n.tenantid, ""){seen} AS v'):
                oid, dom, *last = v.split("|", 2)
                if last and not self.fresh.node_ok(dom, last[0]):
                    continue
                out[oid] = self.env_name(dom) if dom else None
        return out

    def domains_of(self, ids):
        out = {}
        for chunk in pieces(ids):
            for v in self.values(f'MATCH (n) WHERE n.objectid IN [{chunk}] RETURN n.objectid + "|" + coalesce(n.domain, "") AS v'):
                oid, dom = v.split("|", 1)
                out[oid] = self.env_name(dom) if dom else None
        return out

    def walk(self, holders, default_domains, cutoffs, with_sets, deadline):
        # with_sets: masks {node: bits of the holders it reaches}; else the plain walk (every node bit 1). Returns
        # masks, whole domains {env: bits}, first hop {holder: set of nodes}, hops, cut (True when over the deadline)
        masks, whole, first_hop, frontier = {}, {}, {}, {}
        for i, oid in enumerate(holders):
            bit = 1 << i if with_sets else 1
            masks[oid] = masks.get(oid, 0) | bit
            if is_default(oid):
                dom = default_domains.get(oid)
                whole[dom] = whole.get(dom, 0) | bit
            else:
                frontier[oid] = frontier.get(oid, 0) | bit
        hops = 0
        while frontier:
            if time.monotonic() > deadline:
                return masks, whole, first_hop, hops, True
            hops += 1
            grown = {}
            for n, m, dom in self.pairs(frontier, cutoffs):
                if hops == 1:
                    first_hop.setdefault(m, set()).add(n)
                new = frontier[m] & ~masks.get(n, 0)
                if not new:
                    continue
                masks[n] = masks.get(n, 0) | new
                if is_default(n):
                    d = self.env_name(dom) if dom else None
                    whole[d] = whole.get(d, 0) | new
                    self.default_env[n] = d
                else:
                    grown[n] = grown.get(n, 0) | new
            frontier = grown
        return masks, whole, first_hop, hops, False

    def measure(self, holders):
        # {"holders": {holder: {"by_environment": {env: n}, "direct_controllers": n}} (empty in the plain mode),
        #  "by_environment": {env: {"principals", "of", "percent"}}, "mode", "partial", figures of the walk}
        started = time.monotonic()
        holders = sorted(set(holders))
        totals = self.totals()
        cutoffs = self.session_cutoffs()
        default_domains = self.domains_of([h for h in holders if is_default(h)])
        mode = "holders"
        masks, whole, first_hop, hops, cut = self.walk(holders, default_domains, cutoffs, True,
                                                        started + self.conf["timeout"])
        if cut:
            # too long with the holder sets: the plain walk, for the environment's exposure only
            mode = "plain"
            masks, whole, first_hop, hops, cut = self.walk(holders, default_domains, cutoffs, False,
                                                            time.monotonic() + self.conf["timeout"])
        kinds = self.principals(masks)
        per_holder = {}
        if mode == "holders":
            per_holder = {h: {} for h in holders}
            for oid, mask in masks.items():
                env = kinds.get(oid)
                if oid not in kinds or env is None:
                    continue
                i = 0
                while mask:
                    if mask & 1:
                        per_holder[holders[i]][env] = per_holder[holders[i]].get(env, 0) + 1
                    mask >>= 1
                    i += 1
            for env, mask in whole.items():
                for i, h in enumerate(holders):
                    if mask >> i & 1 and env in totals:
                        per_holder[h][env] = totals[env]
            per_holder = {h: {"by_environment": by, "direct_controllers": len(first_hop.get(h, ()))}
                          for h, by in per_holder.items()}
        union = {}
        for oid, env in kinds.items():
            if env is not None:
                union[env] = union.get(env, 0) + 1
        for env in whole:
            if env in totals:
                union[env] = totals[env]
        by_env = {env: {"principals": union.get(env, 0), "of": n, "percent": round(100 * union.get(env, 0) / n, 2)}
                  for env, n in totals.items()}
        top_fixes = self.top_fixes(holders, kinds, totals, default_domains) if not cut else None
        paths = self.upstream(holders) if not cut else None
        return {"holders": per_holder, "paths": paths, "by_environment": by_env, "mode": mode, "partial": cut, "top_fixes": top_fixes,
                "seconds": round(time.monotonic() - started, 1), "hops": hops, "queries": self.queries,
                "pairs": self.pairs_returned, "nodes": len(masks), "session_max_age": self.conf["session_max_age"],
                "sessions_left_out": self.sessions_left_out, "stale_left_out": self.stale_left_out}

    def top_fixes(self, holders, kinds, totals, default_domains, top=20):
        # the objects whose rights carry the most exposure (the report's top fixes): top-level dominators of the walk.
        # A large default group counts its whole domain (its members are not walked): with one, the shares are an
        # approximation (its domain's principals may also be counted one by one)
        exposed = {oid: 1 for oid, env in kinds.items() if env is not None}
        for oid, dom in list(default_domains.items()) + list(self.default_env.items()):
            if dom in totals:
                exposed[oid] = totals[dom]
        order, below = dominators(holders, self.edges, exposed)
        total = sum(exposed.values())
        if not total:
            return {"total": 0, "objects": [], "coverage": {}}
        coverage, acc = {}, 0
        for k, x in enumerate(order, 1):
            acc += below[x]
            for share in (50, 80, 90):
                if share not in coverage and 100 * acc >= share * total:
                    coverage[share] = k
        found = {}
        for chunk in pieces(order[:top]):
            # with properties (20 nodes at most): an Entra object's tenant is not in its name
            graph = self.client.cypher(f"MATCH (n) WHERE n.objectid IN [{chunk}] RETURN n", include_properties=True) or {}
            for n in (graph.get("nodes") or {}).values():
                found[n.get("objectId")] = n
        out, acc = [], 0
        for x in order[:top]:
            acc += below[x]
            rights = {}
            for m, kind in self.edges.get(x, {}).items():
                rights[kind] = rights.get(kind, 0) + 1
            n = found.get(x) or {}
            env = kinds.get(x) or (self.env_name(environment(n)) if environment(n) else None)
            out.append({"objectid": x, "name": n.get("label"), "kind": n.get("kind"), "environment": env,
                        "holder": x in holders, "principals": below[x], "percent": round(100 * below[x] / total, 2),
                        "cumulative": round(100 * acc / total, 2),
                        "rights": dict(sorted(rights.items(), key=lambda kv: -kv[1]))})
        return {"total": total, "objects": out, "coverage": {str(k): v for k, v in coverage.items()},
                "dominators": len(order)}

    def upstream(self, holders, first=5, second=6):
        # for the report's graphs: what reaches each holder, two hops back, from the edges the walk met. The objects
        # reached by the most others first (groups before their members); `first` objects one hop back, `second` in
        # all two hops back; the rest is a count per object
        before = {}
        for n, targets in self.edges.items():
            for m, kind in targets.items():
                before.setdefault(m, []).append((n, kind))
        for m in before:
            before[m].sort(key=lambda nk: (-len(before.get(nk[0], ())), nk[0]))
        out, ids = {}, set(holders)
        for h in holders:
            found = before.get(h, [])
            edges = [[n, h, kind] for n, kind in found[:first]]
            more = {h: len(found) - first} if len(found) > first else {}
            room = second
            for n, _, _ in list(edges):
                found = before.get(n, [])
                take = found[:max(0, min(2, room))]
                room -= len(take)
                edges += [[x, n, kind] for x, kind in take]
                if len(found) > len(take):
                    more[n] = len(found) - len(take)
            ids.update(e[0] for e in edges)
            out[h] = {"edges": edges, "more": more}
        nodes = {}
        for chunk in pieces(sorted(ids)):
            graph = self.client.cypher(f"MATCH (n) WHERE n.objectid IN [{chunk}] RETURN n", include_properties=False) or {}
            for n in (graph.get("nodes") or {}).values():
                nodes[n.get("objectId")] = {"name": n.get("label"), "kind": n.get("kind"), "tier_zero": n.get("isTierZero")}
        return {"holders": out, "nodes": nodes}
