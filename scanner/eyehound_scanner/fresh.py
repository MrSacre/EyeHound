import re

from eyehound import quote, BloodHoundError

from .exposure import days_before, pieces, rows

# Freshness: BloodHound CE keeps what a new collection no longer sees (a member
# removed from a group stays a member). The scanner ages it out at read time:
# what was not seen within `freshness_days` days before the newest collection of its own domain (or tenant) is left
# out of the rules' items and of the exposure walk. Each domain has its own reference date (domains are collected on
# different dates; a domain no longer collected keeps the state of its last collection and gets the stale warning).
# Which date judges what, without a list of the edges BloodHound computes (it changes from version to version):
# - a node: its own lastseen;
# - an edge: both its ends, and its own lastseen when it has one. An edge BloodHound computes at each analysis
#   (ADCS ESC, Owns, DCSync...) carries the analysis date or none: only its ends judge it;
# - local rights (LOCAL): read on each computer, not by LDAP: judged by the computer's newest local group read
#   (LocalToComputer) against its domain's newest one, so a DCOnly collection does not wipe them;
# - sessions: session_max_age (exposure.py).
# In doubt (no date, no domain, a check that fails) the data is kept. The rules run without properties, so the
# items they find get one check: the dates of their nodes and edges, read by objectid.
LOCAL = {"AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "RemoteInteractiveLogonRight", "MemberOfLocalGroup",
         "LocalToComputer"}
ON_COMPUTER = LOCAL - {"MemberOfLocalGroup", "LocalToComputer"}     # computed from the local groups, target: computer
KIND = re.compile(r"^\w+$")
# the newest lastseen of each AD domain's users, computers and groups: its last collection
NEWEST_AD = ("MATCH (n) WHERE n:User OR n:Computer OR n:Group "
             "RETURN n.domain AS environment, max(n.lastseen) AS newest")


class Freshness:
    on_computer = ON_COMPUTER

    def __init__(self, client, days, newest):
        # newest: {domain or tenant id: newest lastseen of its objects}
        self.client, self.days = client, days
        self.cut = {str(env).upper(): days_before(stamp, days) for env, stamp in newest.items() if env and stamp} \
            if days else {}
        self.local_cut = None       # {domain: cutoff of the local group reads}, read when first needed
        self.local_seen = {}        # computer objectid -> newest read of its local groups ("" when never read)
        self.left_out = {}          # rule id -> items left out

    @property
    def on(self):
        return bool(self.cut)

    def literals(self, query):
        r = self.client.post("/api/v2/graphs/cypher", {"query": query, "include_properties": False}, allow_404=True)
        return ((r or {}).get("data") or {}).get("literals") or []

    def values(self, query):
        return [str(cell.get("value")) for cell in self.literals(query)]

    def cutoff(self, *envs):
        found = [self.cut[str(e).upper()] for e in envs if e and str(e).upper() in self.cut]
        return min(found) if found else None

    def node_condition(self, keep=None):
        # the {{fresh_node}} of rules (counting rules: their rows cannot be checked after the query): a condition on
        # the node n, true when n was seen within `days` days of its domain's (or tenant's) last collection, or when
        # that is unknown (no date, a domain with no reference date). keep: the domains / tenant ids to check (the
        # collected ones: foreign tenants made it far slower). "true" when there is none
        cut = {e: c for e, c in self.cut.items() if keep is None or e in keep}
        if not cut:
            return "true"
        env = 'toUpper(coalesce(n.domain, n.tenantid, ""))'
        known = ", ".join(quote(e) for e in sorted(cut))
        return (f"(n.lastseen IS NULL OR NOT {env} IN [{known}] OR "
                + " OR ".join(f"({env} = {quote(e)} AND toString(n.lastseen) >= {quote(c)})"
                              for e, c in sorted(cut.items())) + ")")

    def node_ok(self, env, seen):
        cut = self.cutoff(env)
        return not cut or not seen or seen >= cut

    def load_local(self, computers):
        # the newest local group read of these computers, and once per run each domain's newest one
        if self.local_cut is None:
            self.local_cut = {}
            for row in rows(self.literals("MATCH ()-[r:LocalToComputer]->(c:Computer) "
                                          "RETURN c.domain AS environment, max(r.lastseen) AS newest")):
                if row.get("environment") and row.get("newest"):
                    self.local_cut[str(row["environment"]).upper()] = days_before(row["newest"], self.days)
        todo = [c for c in set(computers) if c not in self.local_seen]
        for chunk in pieces(todo):
            for v in self.values(f"MATCH ()-[r:LocalToComputer]->(c:Computer) WHERE c.objectid IN [{chunk}] "
                                 "WITH c, max(r.lastseen) AS seen "
                                 'RETURN c.objectid + "|" + coalesce(c.domain, "") + "|" + toString(seen) AS v'):
                oid, dom, seen = v.split("|", 2)
                self.local_seen[oid] = (dom.upper(), seen)
        for c in todo:
            self.local_seen.setdefault(c, None)                  # no local group known: not judged

    def edge_ok(self, kind, seen, src_env, dst_env, target=None):
        if kind in ON_COMPUTER:
            known = self.local_seen.get(target)
            cut = known and (self.local_cut or {}).get(known[0])
            return not cut or not known[1] or known[1] >= cut
        if kind in LOCAL:
            cut = (self.local_cut or {}).get(str(dst_env or "").upper())
            return not cut or not seen or seen >= cut
        cut = self.cutoff(src_env, dst_env)
        return not cut or not seen or seen >= cut

    def stale_items(self, found):
        # the keys of the items (before grouping) whose node or edge is no longer fresh
        ids = set()
        for item in found.values():
            for k in ("object", "source", "target"):
                if item.get(k) and item[k].get("objectid"):
                    ids.add(item[k]["objectid"])
        nodes = {}
        for chunk in pieces(sorted(ids)):
            for v in self.values(f"MATCH (n) WHERE n.objectid IN [{chunk}] RETURN n.objectid + \"|\" + "
                                 'coalesce(n.domain, n.tenantid, "") + "|" + coalesce(toString(n.lastseen), "") AS v'):
                oid, env, seen = v.split("|", 2)
                nodes[oid] = (env, seen)
        edges, sources, targets, kinds, computers = {}, set(), set(), set(), set()
        for item in found.values():
            kind = str(item.get("edge") or "")
            if not item.get("source") or not KIND.match(kind):
                continue
            if kind in ON_COMPUTER:
                computers.add(item["target"]["objectid"])       # judged by the computer's local group read
                continue
            kinds.add(kind)
            sources.add(item["source"]["objectid"])
            targets.add(item["target"]["objectid"])
        if computers or kinds & LOCAL:
            self.load_local(computers)
        # every edge of those kinds between those sources and targets (more than the items, but faster than
        # matching the exact keys in Cypher)
        for src in pieces(sorted(sources)):
            for dst in pieces(sorted(targets)):
                for v in self.values(f"MATCH (s)-[r:{'|'.join(sorted(kinds))}]->(t) WHERE s.objectid IN [{src}] "
                                     f'AND t.objectid IN [{dst}] RETURN s.objectid + "|" + type(r) + "|" + t.objectid '
                                     '+ "|" + coalesce(toString(r.lastseen), "") AS v'):
                    s, k, t, seen = v.split("|", 3)
                    edges[f"{s}|{k}|{t}"] = seen
        stale = set()
        for key, item in found.items():
            if item.get("object"):
                env, seen = nodes.get(item["object"]["objectid"], (None, None))
                if not self.node_ok(env, seen):
                    stale.add(key)
                continue
            (s_env, s_seen), (t_env, t_seen) = (nodes.get(item["source"]["objectid"], (None, None)),
                                                nodes.get(item["target"]["objectid"], (None, None)))
            if not (self.node_ok(s_env, s_seen) and self.node_ok(t_env, t_seen)
                    and self.edge_ok(item["edge"], edges.get(key), s_env, t_env, item["target"]["objectid"])):
                stale.add(key)
        return stale


def fresh_node(client, days):
    # {{fresh_node}} for validate --live, from the AD domains' collection dates
    try:
        graph = client.post("/api/v2/graphs/cypher", {"query": NEWEST_AD, "include_properties": False}, allow_404=True)
    except BloodHoundError:
        graph = None                    # dates unknown: every node counts, as in a run
    newest = {row["environment"]: row["newest"] for row in rows(((graph or {}).get("data") or {}).get("literals"))
              if row.get("environment") and row.get("newest")}
    return Freshness(client, days, newest).node_condition()
