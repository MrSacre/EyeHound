# ---- eyehound.py ----
import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

__version__ = "1.0.0"


class BloodHoundError(Exception):
    def __init__(self, status, method, path, body):
        self.status = status
        self.body = body
        super().__init__(f"{method} {path} -> HTTP {status}: {body}")


class BloodHoundClient:
    def __init__(self, url, token_id, token_key, verify=True, proxy=None, timeout=120, retries=2):
        if not url or not token_id or not token_key:
            raise ValueError("url, token_id and token_key are required")
        self.url = url.rstrip("/")
        self.token_id = token_id
        self.token_key = token_key
        self.timeout = timeout
        self.retries = retries

        if verify is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif isinstance(verify, str):
            ctx = ssl.create_default_context(cafile=verify)
        else:
            ctx = ssl.create_default_context()
        proxies = {"http": proxy, "https": proxy} if proxy else {}
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler(proxies))

    @classmethod
    def from_env(cls):
        verify = os.environ.get("BH_VERIFY_TLS", "true")
        if verify.lower() in ("true", "false"):
            verify = verify.lower() == "true"
        return cls(os.environ.get("BH_URL"), os.environ.get("BH_TOKEN_ID"), os.environ.get("BH_TOKEN_KEY"),
                   verify=verify, proxy=os.environ.get("BH_PROXY"))

    def __repr__(self):
        return f"BloodHoundClient({self.url}, token_id={self.token_id})"

    def _sign(self, method, uri, body):
        now = datetime.datetime.now().astimezone().isoformat("T")
        digest = hmac.new(self.token_key.encode(), (method + uri).encode(), hashlib.sha256)
        digest = hmac.new(digest.digest(), now[:13].encode(), hashlib.sha256)
        digest = hmac.new(digest.digest(), body or b"", hashlib.sha256)
        return {
            "Authorization": f"bhesignature {self.token_id}",
            "RequestDate": now,
            "Signature": base64.b64encode(digest.digest()).decode(),
        }

    def request(self, method, path, params=None, body=None, allow_404=False, timeout=None):
        params = {k: v for k, v in (params or {}).items() if v is not None}
        uri = f"{path}?{urlencode(params)}" if params else path
        data = json.dumps(body).encode() if body is not None else None

        for attempt in range(self.retries + 1):
            headers = {"User-Agent": f"eyehound/{__version__}", "Content-Type": "application/json"}
            headers.update(self._sign(method, uri, data))
            req = urllib.request.Request(self.url + uri, data=data, headers=headers, method=method)
            try:
                with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else None
            except TimeoutError:
                # a slow query would be as slow the next time: no retry
                raise BloodHoundError(0, method, uri, "timeout") from None
            except urllib.error.HTTPError as e:
                if e.code == 404 and allow_404:
                    return None
                if e.code in (429, 500, 502, 503, 504) and attempt < self.retries:
                    time.sleep(2 ** attempt)
                    continue
                raise BloodHoundError(e.code, method, uri, e.read().decode(errors="replace")) from None
            except urllib.error.URLError as e:
                if attempt < self.retries:
                    time.sleep(2 ** attempt)
                    continue
                raise BloodHoundError(0, method, uri, str(e.reason)) from None
            except (http.client.HTTPException, ConnectionError) as e:
                # the server dropped the connection (seen when a request crashes BloodHound): no retry
                raise BloodHoundError(0, method, uri, f"connection closed: {e}") from None

    def get(self, path, allow_404=False, **params):
        return self.request("GET", path, params=params, allow_404=allow_404)

    def post(self, path, body=None, allow_404=False, timeout=None):
        return self.request("POST", path, body=body, allow_404=allow_404, timeout=timeout)

    def cypher(self, query, include_properties=True, timeout=None):
        # BloodHound returns 404 when a query has no result
        resp = self.post("/api/v2/graphs/cypher", {"query": query, "include_properties": include_properties},
                         allow_404=True, timeout=timeout)
        data = (resp or {}).get("data") or {}
        return {"nodes": data.get("nodes", {}), "edges": data.get("edges", []),
                "literals": data.get("literals", [])}

    def health(self):
        return self.get("/api/v2/self")["data"]


KINDS = {"user": "User", "computer": "Computer", "group": "Group",
         "azuser": "AZUser", "azgroup": "AZGroup", "azdevice": "AZDevice"}
AD_LABELS = {"User", "Computer", "Group"}
AD_KINDS = {"user", "computer", "group"}

# characters AD forbids in sAMAccountName ("\" is handled apart, as the DOMAIN\name separator)
FORBIDDEN = set('"[]:;|=+*?<>/,')
# no displayname: a login that is also a first name would match every person with that first name
FOOTPRINT_FIELDS = ["name", "samaccountname", "userprincipalname", "email", "description"]
MATCH_TYPES = ["exact", "word", "partial"]
API_PATHS = {"user": "users", "computer": "computers", "group": "groups"}

# relation name -> BloodHound route
RELATIONS = {
    "user": {
        "sessions": "sessions", "admin_rights": "admin-rights", "controllables": "controllables",
        "controllers": "controllers", "memberships": "memberships", "rdp_rights": "rdp-rights",
        "ps_remote_rights": "ps-remote-rights", "dcom_rights": "dcom-rights",
        "sql_admin_rights": "sql-admin-rights", "constrained_delegation": "constrained-delegation-rights",
    },
    "computer": {
        "sessions": "sessions", "admin_users": "admin-users", "controllers": "controllers",
        "memberships": "group-membership", "rdp_users": "rdp-users", "ps_remote_users": "ps-remote-users",
        "dcom_users": "dcom-users", "sql_admins": "sql-admins", "admin_rights": "admin-rights",
        "rdp_rights": "rdp-rights", "ps_remote_rights": "ps-remote-rights", "dcom_rights": "dcom-rights",
        "controllables": "controllables", "constrained_users": "constrained-users",
        "constrained_delegation": "constrained-delegation-rights",
    },
    "group": {
        "members": "members", "admin_rights": "admin-rights", "controllables": "controllables",
        "controllers": "controllers", "memberships": "memberships", "sessions": "sessions",
        "rdp_rights": "rdp-rights", "ps_remote_rights": "ps-remote-rights", "dcom_rights": "dcom-rights",
    },
}
# controllers / controllables are read in graph mode, to get the right (edge type) and who holds it.
# "large default groups", the groups everyone is in: Everyone, Authenticated Users,
# BUILTIN\Users, Domain Users, Domain Computers. A right they hold is everyone's, not one account's.
# ---- settings: the values EyeHound's rules use, in one place
# entity list routes: BloodHound builds the whole list at every call, so a page of 500 costs the same as 20
PAGE_SIZE = 500
# items per list in the summary card (count and truncated tell the rest); relations() takes its own limit
CARD_LIMIT = 500
# display names compared by identities: whole names only (a first name alone would match every namesake)
DISPLAYNAME_MIN_WORDS = 2
DISPLAYNAME_MIN_CHARS = 5
# ---- end of settings
DEFAULT_GROUP_SIDS = ["-S-1-1-0", "-S-1-5-11", "-S-1-5-32-545", "-513", "-515"]
# relations: the counter of the items a relation leaves out of its list
RELATION_COUNTERS = {"controllers": "tier_zero_holders", "controllables": "default_group_targets"}
# identities: best first
CONFIDENCE = ["input", "certain", "high", "medium", "low"]
# an identities() item without its properties: the summary card and the integrations
IDENTITY_ITEM = ("name", "objectid", "kind", "domain", "tier_zero", "confidence", "reason", "evidence", "collected")
ACCOUNT_KINDS = ["user", "azuser"]
IDENTITY_FIELDS = ["name", "samaccountname", "userprincipalname", "email"]
# Administrator, Guest, krbtgt, DefaultAccount: same name in every domain, never one person
BUILTIN_RIDS = ("-500", "-501", "-502", "-503")
# AD <-> Entra link built by BloodHound when an Entra user's onpremid is an AD user's objectid
SYNCED = {"user": ("SyncedToEntraUser", "AZUser"), "azuser": ("SyncedToADUser", "User")}
DEFAULT_RELATIONS = {
    "user": ["sessions", "admin_rights", "memberships", "controllers", "controllables", "synced"],
    "computer": ["sessions", "admin_users", "memberships", "controllers"],
    "group": ["members", "admin_rights", "controllers"],
    "azuser": ["synced"],
}

# edge kinds BloodHound walks for attack paths, used when /api/v2/extensions-edges is not available
# (OpenGraph feature flag off, or no OpenGraphRead permission).
# From PathfindingRelationships() in BloodHound's graphschema (ad + azure), v9.10.1: 109 kinds, v9.3.0 is a
# subset (104). A kind absent from the graph is no error in Cypher.
TRAVERSABLE_EDGES = [
    "ADCSESC1", "ADCSESC10a", "ADCSESC10b", "ADCSESC13", "ADCSESC16", "ADCSESC3", "ADCSESC4", "ADCSESC6a",
    "ADCSESC6b", "ADCSESC9a", "ADCSESC9b", "AZAKSContributor", "AZAddMembers", "AZAddOwner", "AZAddSecret",
    "AZAppAdmin", "AZAuthenticatesTo", "AZAutomationContributor", "AZAvereContributor", "AZCloudAppAdmin",
    "AZContains", "AZContributor", "AZExecuteCommand", "AZGetCertificates", "AZGetKeys", "AZGetSecrets",
    "AZGlobalAdmin", "AZGrant", "AZGrantSelf", "AZHasRole", "AZKeyVaultContributor", "AZLogicAppContributor",
    "AZMGAddMember", "AZMGAddOwner", "AZMGAddSecret", "AZMGGrantAppRoles", "AZMGGrantRole", "AZManagedIdentity",
    "AZMemberOf", "AZNodeResourceGroup", "AZOwner", "AZOwns", "AZPrivilegedAuthAdmin", "AZPrivilegedRoleAdmin",
    "AZResetPassword", "AZRoleApprover", "AZRoleEligible", "AZRunsAs", "AZUserAccessAdministrator",
    "AZVMAdminLogin", "AZVMContributor", "AZWebsiteContributor", "AbuseTGTDelegation", "AddAllowedToAct",
    "AddKeyCredentialLink", "AddMember", "AddSelf", "AdminTo", "AllExtendedRights", "AllowedToAct",
    "AllowedToDelegate", "CanApplyGPO", "CanPSRemote", "CanRDP", "ClaimSpecialIdentity", "CoerceAndRelayNTLMToADCS",
    "CoerceAndRelayNTLMToADCSRPC", "CoerceAndRelayNTLMToLDAP", "CoerceAndRelayNTLMToLDAPS",
    "CoerceAndRelayNTLMToSMB", "CoerceToTGT", "Contains", "ContainsIdentity", "DCFor", "DCSync", "DumpSMSAPassword",
    "ExecuteDCOM", "ForceChangePassword", "GPLink", "GPOAppliesTo", "GenericAll", "GenericWrite", "GoldenCert",
    "HasSIDHistory", "HasSession", "HasTrustKeys", "ManageCA", "ManageCertificates", "MemberOf", "Owns",
    "OwnsLimitedRights", "PropagatesACEsTo", "ReadGMSAPassword", "ReadLAPSPassword", "SQLAdmin", "SameForestTrust",
    "ServerIs", "SpoofSIDHistory", "SyncLAPSPassword", "SyncedToADUser", "SyncedToEntraUser",
    "WriteAccountRestrictions", "WriteAltSecurityIdentities", "WriteDacl", "WriteGPLink", "WriteOwner",
    "WriteOwnerLimitedRights", "WritePublicInformation", "WriteSPN",
]

# summary: properties BloodHound collects that matter for triage, kept when true
RISK_FLAGS = ["admincount", "hasspn", "dontreqpreauth", "passwordnotreqd", "pwdneverexpires",
              "unconstraineddelegation", "trustedtoauth"]

EMAIL_RE = re.compile(r"^[^@\s\"\\]+@[^@\s\"\\]+$")
EDGE_KIND_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
OBJECTID_RE = re.compile(r"^([A-Z0-9.-]+-)?S-1-\d+(-\d+)+$|^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$", re.I)


def iso_date(value):
    # EyeHound's dates: ISO 8601 to the second, UTC (BloodHound sends nanoseconds, too many for most parsers)
    if not value:
        return None
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$", str(value))
    if not m:
        return value
    date = datetime.datetime.fromisoformat(m.group(1) + ((m.group(3) or "Z").replace("Z", "+00:00")))
    return date.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class EyeHound(BloodHoundClient):

    def resolve(self, identifier, kind=None):
        value = (identifier or "").strip()
        if not value or len(value) > 256:
            raise ValueError("identifier must be 1 to 256 characters")
        if kind is not None and kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        labels = [KINDS[kind]] if kind else list(KINDS.values())

        if OBJECTID_RE.match(value):
            where = f"n.objectid = {quote(value.upper())}"
            return self._find(labels, lambda label: where, "objectid")

        if FORBIDDEN & set(value) or value.count("\\") > 1:
            raise ValueError(f"invalid account or computer name: {identifier!r}")

        if "\\" in value:
            netbios, name = value.split("\\")
            if not netbios or not name:
                raise ValueError(f"DOMAIN\\name needs both parts: {identifier!r}")
            fqdns = self._domain_fqdns(netbios)
            return self._find(labels, lambda label: self._exact_in_domains(label, name, fqdns), "netbios")

        if "@" in value:
            found = self._find(labels, lambda label: None if label == "Computer" else
                               f"n.name = {quote(value.upper())}", "name")
            if found:
                return found
            # the UPN of an AD user (an Entra user is named after its UPN), then the email of AD and Entra users
            if kind in (None, "user"):
                where = f"toLower(n.userprincipalname) = {quote(value.lower())}"
                found = self._find(["User"], lambda label: where, "upn")
            labels = [KINDS[k] for k in ACCOUNT_KINDS if kind in (None, k)]
            if not found and labels:
                where = f"toLower(n.email) = {quote(value.lower())}"
                found = self._find(labels, lambda label: where, "email")
            return found

        found = self._find(labels, lambda label: self._bare_name(label, value), "short_name")
        for obj in found:
            if obj["name"] == value.upper().rstrip("$"):
                obj["matched_on"] = "name"

        # a computer name comes from dNSHostName, which can differ from the account (spoofing, Certifried)
        if value.endswith("$") and "Computer" in labels:
            known = {obj["objectid"] for obj in found}
            where = f"toUpper(n.samaccountname) = {quote(value.upper())}"
            found += [obj for obj in self._find(["Computer"], lambda label: where, "samaccountname")
                      if obj["objectid"] not in known]
        return found

    def footprint(self, identifier, kind=None, strict=False, limit=200):
        term = self._term(identifier)
        if len(term) < 3 or len(term) > 256:
            raise ValueError(f"the name part of {identifier!r} ({term!r}) must be 3 to 256 characters")
        if FORBIDDEN & set(term) or "\\" in term:
            raise ValueError(f"invalid term: {identifier!r}")
        if kind is not None and kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        labels = [KINDS[kind]] if kind else list(KINDS.values())

        word = re.compile(r"(?<![^\W_])" + re.escape(term) + r"(?![^\W_])")

        results = []
        for label in labels:
            graph = self.cypher(f"MATCH (n:{label}) WHERE {self._footprint_where(label, term)} RETURN n LIMIT {int(limit)}")
            for node in graph["nodes"].values():
                obj = self._to_object(node, label)
                matches = []
                for field in FOOTPRINT_FIELDS:
                    value = obj["properties"].get(field)
                    match_type = self._match_type(field, value, term, word, label)
                    if match_type:
                        matches.append({"field": field, "value": value, "type": match_type})
                if not matches:
                    continue
                matches.sort(key=lambda m: MATCH_TYPES.index(m["type"]))
                if strict and matches[0]["type"] == "partial":
                    continue
                obj["match_type"] = matches[0]["type"]
                obj["matches"] = matches
                results.append(obj)

        kinds = list(KINDS)
        results.sort(key=lambda o: (MATCH_TYPES.index(o["match_type"]), kinds.index(o["kind"]), o["name"] or ""))
        return results

    def _footprint_where(self, label, term):
        # same cut as _match_type: the domain is left out, so it cannot fill the limit
        if label == "Computer" and "." not in term:
            conditions = [f'(n.name CONTAINS {quote(term.upper())} AND head(split(n.name, ".")) CONTAINS {quote(term.upper())})']
        else:
            conditions = [self._before_at("n.name", term.upper())]
        conditions += [self._before_at(f"toLower(n.{field})", term) for field in ("userprincipalname", "email")]
        conditions += [f"toLower(n.{field}) CONTAINS {quote(term)}" for field in ("samaccountname", "description")]
        return " OR ".join(conditions)

    def _before_at(self, expr, term):
        # the part before the @ contains the term; BloodHound's Cypher has no CASE and breaks split()[0].
        # A name with several @ (allowed in a sAMAccountName) is matched whole, _match_type cuts it at the last @
        # The plain CONTAINS goes first: AND stops at the first false, so split() only runs on the few values that
        # contain the term (about 10 times faster on a large AD)
        at = '"@"'
        return (f"({expr} CONTAINS {quote(term)} AND (head(split({expr}, {at})) CONTAINS {quote(term)} "
                f"OR size(split({expr}, {at})) > 2))")

    def identities(self, obj):
        # obj is a resolve result: the other accounts of the same person, the object itself left out
        kind, objectid = self._check(obj, ACCOUNT_KINDS)
        if not obj.get("properties"):
            obj = dict(obj, **self._node(kind, objectid))
        found = {}

        def add(obj, confidence, reason, evidence):
            current = found.get(obj["objectid"])
            if current and CONFIDENCE.index(current["confidence"]) <= CONFIDENCE.index(confidence):
                return
            item = {"name": obj["name"], "objectid": obj["objectid"], "kind": obj["kind"], "domain": obj.get("domain"),
                    "tier_zero": obj.get("tier_zero"), "confidence": confidence, "reason": reason, "evidence": evidence}
            item["collected"] = obj.get("collected", True)
            item["properties"] = obj.get("properties") or {}
            found[obj["objectid"]] = item

        # the object is the input: it is never added again, its synced twin is certain
        add(obj, "input", "resolved", None)
        seeds = list(found.values())

        # search the login of the account, and the local part of its emails
        logins = {self._term(s["name"]) for s in seeds if s["name"]}
        addresses = {a for s in seeds for a in self._addresses(s)}
        terms = [(login, "same_login") for login in logins]
        terms += [(a.split("@")[0], "email_login") for a in addresses if a.split("@")[0] not in logins]
        for term, exact_reason in terms:
            if len(term) < 3 or FORBIDDEN & set(term):
                continue
            for kind in ACCOUNT_KINDS:
                for hit in self.footprint(term, kind, strict=True):
                    if hit["objectid"] in found or hit["objectid"].endswith(BUILTIN_RIDS):
                        continue
                    shared = addresses & self._addresses(hit)
                    match = next((m for m in hit["matches"] if m["field"] in IDENTITY_FIELDS), None)
                    if shared:
                        add(hit, "high", "same_email", sorted(shared)[0])
                    elif match and match["type"] == "exact":
                        add(hit, "medium", exact_reason, match["value"])
                    elif match and exact_reason == "same_login":   # no variants of an email local part
                        add(hit, "low", "name_variant", match["value"])

        self._add_same_displayname(seeds, found, add)
        self._add_synced(found, add)
        order = list(KINDS)
        others = [i for i in found.values() if i["objectid"] != objectid]
        return sorted(others, key=lambda i: (CONFIDENCE.index(i["confidence"]), order.index(i["kind"]), i["name"] or ""))

    def _add_same_displayname(self, seeds, found, add):
        # "DOE John" <-> "DOE John(admin)", both ways: the full display name of an input account is in the
        # other one, or the other one is in it (from the admin account back to the main one). Never a single word
        searched, variants, inputs = set(), set(), set()
        for seed in seeds:
            raw = " ".join(str((seed.get("properties") or {}).get("displayname") or "").lower().split())
            words = re.findall(r"[^\W_]+", raw)
            if len(words) < DISPLAYNAME_MIN_WORDS or len(raw) < DISPLAYNAME_MIN_CHARS or len(raw) > 256:
                continue
            searched.add(raw)
            inputs.add(raw)
            variants.add(" ".join(words))
            if len(words) == 2:
                searched.add(f"{words[1]} {words[0]}")      # "John DOE"
                variants.add(f"{words[1]} {words[0]}")
        if not searched:
            return
        where = " OR ".join([f"toLower(n.displayname) CONTAINS {quote(name)}" for name in sorted(searched)] +
                            # an empty display name is in every string: the size check keeps them out
                            [f"(size(n.displayname) >= {DISPLAYNAME_MIN_CHARS} AND {quote(name)} CONTAINS "
                             f"toLower(n.displayname))" for name in sorted(inputs)])
        for kind in ACCOUNT_KINDS:
            graph = self.cypher(f"MATCH (n:{KINDS[kind]}) WHERE {where} RETURN n LIMIT 100")
            for node in graph["nodes"].values():
                obj = self._to_object(node, KINDS[kind])
                if obj["objectid"] in found or obj["objectid"].endswith(BUILTIN_RIDS):
                    continue
                display = obj["properties"].get("displayname")
                normalized = " ".join(re.findall(r"[^\W_]+", str(display or "").lower()))
                if normalized in variants:
                    add(obj, "medium", "same_displayname", display)
                elif any(self._words_in(v, normalized) for v in variants):
                    add(obj, "low", "displayname_variant", display)
                elif len(normalized.split()) >= DISPLAYNAME_MIN_WORDS and any(self._words_in(normalized, v) for v in variants):
                    add(obj, "low", "displayname_variant", display)      # the other way: it is in ours

    def _words_in(self, needle, text):
        # needle is in text as whole words ("doe john" in "doe john admin", not in "doe johnny")
        return re.search(r"(?<![^\W_])" + re.escape(needle) + r"(?![^\W_])", text) is not None

    def _add_synced(self, found, add):
        # AD <-> Entra twins of every account found, in one query
        accounts = [i for i in found.values() if OBJECTID_RE.match(i["objectid"] or "")]
        if not accounts:
            return
        ids = ", ".join(quote(i["objectid"]) for i in accounts)
        graph = self.cypher(f"MATCH p=(n)-[:SyncedToEntraUser|SyncedToADUser]->(m) WHERE n.objectid IN [{ids}] RETURN p")
        for edge in graph["edges"]:
            source, target = graph["nodes"].get(edge.get("source")), graph["nodes"].get(edge.get("target"))
            parent = found.get((source or {}).get("objectId"))
            if not parent or not target or target.get("kind") not in ("User", "AZUser"):
                continue
            # a twin is never surer than the account it is linked to
            confidence = CONFIDENCE[max(1, CONFIDENCE.index(parent["confidence"]))]
            add(self._to_object(target, target["kind"]), confidence, "synced", parent["name"])
        for parent in accounts:
            onpremid = (parent["properties"].get("onpremid") or "").upper()
            if parent["kind"] == "azuser" and OBJECTID_RE.match(onpremid) and onpremid not in found:
                # synced from an AD domain BloodHound never collected: only its SID is known
                orphan = {"name": None, "objectid": onpremid, "kind": "user", "collected": False}
                add(orphan, CONFIDENCE[max(1, CONFIDENCE.index(parent["confidence"]))], "synced", parent["name"])

    def _term(self, identifier):
        # CORP\jdoe, jdoe@corp.local, JDOE$ -> jdoe
        term = (identifier or "").strip()
        if "\\" in term:
            term = term.split("\\")[-1]
        if "@" in term:
            term = term.rsplit("@", 1)[0]
        return term.rstrip("$").lower()

    def _addresses(self, obj):
        props = obj.get("properties") or {}
        values = [str(props.get(field) or "").lower() for field in ("email", "userprincipalname")]
        return {value for value in values if "@" in value}

    def relations(self, obj, names=None, limit=500):
        kind, objectid = self._check(obj, DEFAULT_RELATIONS)
        valid = list(RELATIONS.get(kind, {})) + (["synced"] if kind in SYNCED else [])
        if names is None:
            names = DEFAULT_RELATIONS[kind]
        elif isinstance(names, str):
            names = [names]
        unknown = [n for n in names if n not in valid]
        if unknown:
            raise ValueError(f"unknown {kind} relation {', '.join(unknown)}, valid: {', '.join(valid)}")

        base = f"/api/v2/{API_PATHS.get(kind)}/{objectid}"
        tier_zero = obj.get("tier_zero")
        if tier_zero is None and "controllables" in names:
            tier_zero = self._is_tier_zero(kind, objectid)
        result, todo = {}, []
        for name in names:
            if name == "controllables" and tier_zero:
                # a Tier Zero object controls the whole domain, the list says nothing more
                result[name] = {"skipped": "tier_zero"}
            else:
                todo.append(name)

        def fetch(name):
            if name == "synced":
                return self._synced(obj, kind, objectid)
            if name == "controllers":
                return self._controllers(f"{base}/controllers", objectid, limit)
            if name == "controllables":
                return self._controllables(f"{base}/controllables", objectid, limit)
            return self._relation(f"{base}/{RELATIONS[kind][name]}", limit)

        if todo:
            with ThreadPoolExecutor(max_workers=min(8, len(todo))) as pool:
                futures = {name: pool.submit(fetch, name) for name in todo}
            for name, future in futures.items():
                try:
                    result[name] = future.result()
                except BloodHoundError as e:
                    result[name] = {"error": str(e)}
        return {name: self._relation_result(name, result[name]) for name in names}

    def _relation_result(self, name, found):
        # every relation has the same keys, None when they do not apply (its counter is None when it was not read)
        out = {"count": None, "truncated": False}
        if name in RELATION_COUNTERS:
            out[RELATION_COUNTERS[name]] = None
        out.update(items=[], skipped=None, error=None)
        out.update(found)
        return out

    def path_to_tier0(self, obj, timeout=60):
        kind, objectid = self._check(obj, KINDS)
        result = {"exists": None, "scope": None, "path": None, "default_group_path": None, "skipped": None, "error": None}
        tier_zero = obj.get("tier_zero")
        if tier_zero is None:
            tier_zero = self._is_tier_zero(kind, objectid)
        if tier_zero:
            return dict(result, exists=True, skipped="tier_zero")

        # the target is a domain or an Entra tenant: every Tier Zero object controls one, and a fixed target
        # keeps the search fast without a depth limit. The object's own domain first, then any of them.
        edges = "|".join(self.traversable_edges())
        start = (f"MATCH p=shortestPath((s:{KINDS[kind]})-[:{edges}*1..]->(t)) "
                 f"WHERE s.objectid = {quote(objectid)} AND ")
        targets = [("any_domain", "(t:Domain OR t:AZTenant)")]
        same = self._same_domain(obj)
        if same:
            targets.insert(0, ("same_domain", same))

        default_group = self._default_group({"objectid": objectid})
        try:
            for scope, target in targets:
                shortest, own_path, via, error = self._shortest(start + target, objectid, timeout, default_group)
                if shortest is None:
                    continue
                result["exists"] = True
                if via and not result["default_group_path"]:
                    result["default_group_path"] = dict(shortest, via=via)
                if error:
                    # the own path search failed: keep what is known, never a false "no path"
                    return dict(result, error=error)
                if own_path:
                    return dict(result, path=own_path, scope=scope)
                if default_group:
                    return dict(result, skipped="default_group")
        except BloodHoundError as e:
            return dict(result, error=str(e))
        if result["exists"] is None:
            result["exists"] = False
        return result

    def _shortest(self, match, objectid, timeout, default_group):
        # shortest path, and the object's own path when the shortest one goes through a group everyone is in
        order = " RETURN p ORDER BY length(p) LIMIT 1"
        shortest = self._path(self.cypher(match + order, timeout=timeout), objectid)
        via = next((hop["name"] for hop in (shortest or {}).get("hops", []) if self._default_group(hop)), None)
        if shortest is None or via is None:
            return shortest, shortest, None, None
        if default_group:
            return shortest, None, via, None
        avoid = " OR ".join(f"x.objectid ENDS WITH {quote(sid)}" for sid in DEFAULT_GROUP_SIDS)
        try:
            own_path = self._path(self.cypher(f"{match} AND none(x IN nodes(p) WHERE {avoid}){order}",
                                              timeout=timeout), objectid)
        except BloodHoundError as e:
            return shortest, None, via, str(e)
        return shortest, own_path, via, None

    def _same_domain(self, obj):
        props = obj.get("properties") or {}
        domainsid = str(props.get("domainsid") or "").upper()
        tenantid = str(props.get("tenantid") or "").upper()
        domain = str(obj.get("domain") or "").upper()
        if obj.get("kind", "").startswith("az"):
            return f"t:AZTenant AND t.objectid = {quote(tenantid)}" if OBJECTID_RE.match(tenantid) else None
        if OBJECTID_RE.match(domainsid):
            return f"t:Domain AND t.objectid = {quote(domainsid)}"
        if re.match(r"^[A-Z0-9.-]+$", domain):
            return f"t:Domain AND t.name = {quote(domain)}"
        return None

    def summary(self, obj, identities=True, timeout=60, limit=CARD_LIMIT):
        kind, objectid = self._check(obj, KINDS)
        if not obj.get("properties"):
            obj = dict(obj, **self._node(kind, objectid))
        card = {"name": obj.get("name"), "objectid": objectid, "kind": kind, "domain": obj.get("domain"),
                "tier_zero": obj.get("tier_zero")}

        tasks = {"path": lambda: self.path_to_tier0(obj, timeout), "data_as_of": self._data_as_of}
        if kind in DEFAULT_RELATIONS:
            tasks["relations"] = lambda: self.relations(obj, limit=limit)
        login = self._term(obj.get("name") or "")
        if identities and kind in ACCOUNT_KINDS:
            tasks["identities"] = lambda: self.identities(obj)
        # built-in accounts (Administrator, Guest...): what mentions their name is not theirs
        builtin = objectid.endswith(BUILTIN_RIDS)
        if kind in ACCOUNT_KINDS and len(login) >= 3 and not FORBIDDEN & set(login) and not builtin:
            # objects that mention the login: the person's workstations, service accounts they own, groups...
            tasks["related"] = lambda: self._mentions(kind, objectid, login)
            email = str((obj.get("properties") or {}).get("email") or "").strip().lower()
            if EMAIL_RE.match(email):
                tasks["same_email"] = lambda: self._same_email(email)
        with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            futures = {name: pool.submit(task) for name, task in tasks.items()}
        results, errors = {}, {}
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except BloodHoundError as e:
                errors[name] = str(e)

        # every key always there, None when it does not apply
        path = results.get("path") or {}
        own = path.get("path") or {}
        card["path_to_tier0"] = {
            "exists": path.get("exists"), "scope": path.get("scope"), "length": own.get("length"),
            "text": own.get("text"),
            # short hops for the card, the full ones (objectid, last_seen) stay in path_to_tier0()
            "hops": [{k: h[k] for k in ("name", "kind", "tier_zero", "edge")} for h in own["hops"]] if own else None,
            "default_group_via": (path.get("default_group_path") or {}).get("via"),
            "skipped": path.get("skipped"),
            "error": path.get("error") if "path" in results else errors.get("path")}
        # the relations() output, lists capped at limit; None for a kind with no relation (azgroup, azdevice) or
        # when the whole call failed (see errors)
        card["relations"] = results.get("relations")
        card["risk_flags"] = self._risk_flags(obj)
        # None: not searched (not an account, identities=False, built-in account) or failed (see errors); []: nothing
        card["identities"] = None
        if "identities" in results:
            card["identities"] = [{k: i[k] for k in IDENTITY_ITEM} for i in results["identities"]]
        card["related"] = None
        if "related" in results:
            mentions, controlled, error = results["related"]
            card["related"] = self._related(mentions, results.get("relations") or {}, controlled,
                                            {objectid} | {i["objectid"] for i in card["identities"] or []},
                                            results.get("same_email") or [])
            if error:
                errors["related_links"] = error
        card["data_as_of"] = results.get("data_as_of")
        card["errors"] = errors
        return card

    def _mentions(self, kind, objectid, login):
        # footprint of the login, and which of those objects the account controls (one targeted query)
        mentions = self.footprint(login, limit=50)
        targets = [o["objectid"] for o in mentions if o["objectid"] != objectid and OBJECTID_RE.match(o["objectid"] or "")]
        if kind != "user" or not targets:
            return mentions, set(), None
        try:
            return mentions, self._controlled(objectid, targets), None
        except BloodHoundError as e:
            return mentions, set(), str(e)

    def _controlled(self, objectid, targets):
        # any right of the account, or of one of its groups, on the targets (MemberOf is the way, never the right)
        ids = ", ".join(quote(t) for t in targets)
        graph = self.cypher(f"MATCH p=(s:User)-[:MemberOf*0..]->(g)-[r]->(m) WHERE s.objectid = {quote(objectid)} "
                            f"AND m.objectid IN [{ids}] AND type(r) <> \"MemberOf\" RETURN p LIMIT 500",
                            include_properties=False)
        nodes = graph["nodes"]
        return {nodes[e["target"]].get("objectId") for e in graph["edges"]
                if (e.get("kind") or e.get("label")) != "MemberOf" and e.get("target") in nodes}

    def _same_email(self, email):
        # objects whose email is the account's email (exact), or has the same part before the @ (local_part)
        local = email.split("@")[0]
        if len(local) < 3:
            return []
        found = []
        for label in ("User", "Group", "AZUser"):
            graph = self.cypher(f"MATCH (n:{label}) WHERE toLower(n.email) STARTS WITH {quote(local + '@')} "
                                f"RETURN n LIMIT 50")
            for node in graph["nodes"].values():
                obj = self._to_object(node, label)
                value = str(obj["properties"].get("email") or "")
                found.append(dict(obj, match_type="exact" if value.lower() == email else "local_part",
                                  match_field="email", match_value=value))
        return found

    def _related(self, mentions, relations, controlled, known, same_email=()):
        # objects whose text mentions the account, confirmed by the graph: admin > session or control > text only
        links = {}
        for relation, link in (("admin_rights", "admin"), ("sessions", "session")):
            for item in (relations.get(relation) or {}).get("items") or []:
                links.setdefault(item.get("objectid"), []).append(link)
        for target in controlled:
            links.setdefault(target, []).append("controls")
        related = {}

        def add(o, match, text_confidence):
            if o["objectid"] in known:
                return
            found = links.get(o["objectid"], [])
            confidence = "certain" if "admin" in found else "high" if found else text_confidence
            if confidence is None:
                return
            current = related.get(o["objectid"])
            if current and CONFIDENCE.index(current["confidence"]) <= CONFIDENCE.index(confidence):
                return
            related[o["objectid"]] = {"name": o["name"], "objectid": o["objectid"], "kind": o["kind"],
                                      "tier_zero": o["tier_zero"], "confidence": confidence, "links": found,
                                      "match": {"field": match["field"], "value": match["value"],
                                                "type": match["type"]}}

        for o in mentions:
            # the login inside an email or a UPN (jdoe in mjdoe@...) says nothing: only the other fields count,
            # an email-only match stays when the graph links it to the account
            matches = o["matches"]
            text = [m for m in matches if m["field"] not in ("email", "userprincipalname")]
            if text:
                add(o, text[0], "low" if text[0]["type"] == "partial" else "medium")
            else:
                add(o, matches[0], None)
        for o in same_email:
            add(o, {"field": "email", "value": o["match_value"], "type": o["match_type"]},
                "high" if o["match_type"] == "exact" else "medium")
        related = list(related.values())
        related.sort(key=lambda r: (CONFIDENCE.index(r["confidence"]), r["kind"], r["name"] or ""))
        return related

    def _risk_flags(self, obj):
        props, kind = obj.get("properties") or {}, obj.get("kind")
        if kind not in AD_KINDS:
            return []
        objectid = str(obj.get("objectid") or "")
        is_dc = props.get("isdc") is True
        flags = [flag for flag in RISK_FLAGS if props.get(flag) is True]
        if obj.get("tier_zero"):
            flags = [f for f in flags if f != "admincount"]             # only news on an object that is not admin now
        if objectid.endswith("-502"):
            flags = [f for f in flags if f != "hasspn"]                  # krbtgt always has an SPN
        if is_dc:
            flags = [f for f in flags if f != "unconstraineddelegation"]  # DCs are unconstrained by design
        if props.get("sidhistory"):
            flags.append("sidhistory")
        if kind == "computer":
            if props.get("haslaps") is False and not is_dc:
                flags.append("no_laps")
            host = str(obj.get("name") or "").split(".")[0].upper()
            account = str(props.get("samaccountname") or "").rstrip("$").upper()
            # a computer name comes from dNSHostName, which can be spoofed; samaccountname is cut at 15 characters
            if host and account and host != account and not (len(account) == 15 and host.startswith(account)):
                flags.append("name_mismatch")
        return flags

    def _data_as_of(self):
        status = (self.get("/api/v2/datapipe/status", allow_404=True) or {}).get("data") or {}
        return iso_date(status.get("last_complete_analysis_at"))

    def _node(self, kind, objectid):
        graph = self.cypher(f"MATCH (n:{KINDS[kind]}) WHERE n.objectid = {quote(objectid)} RETURN n")
        node = next(iter(graph["nodes"].values()), None)
        return self._to_object(node, KINDS[kind]) if node else {}

    def _is_tier_zero(self, kind, objectid):
        graph = self.cypher(f"MATCH (n:{KINDS[kind]}) WHERE n.objectid = {quote(objectid)} RETURN n",
                            include_properties=False)
        return any(node.get("isTierZero") for node in graph["nodes"].values())

    def traversable_edges(self):
        # edge kinds BloodHound walks for attack paths (built-in and OpenGraph extensions); public: the scanner and
        # custom Cypher use it
        # the route needs the OpenGraph feature flag and the OpenGraphRead permission: 404 / 403 without them
        try:
            resp = self.get("/api/v2/extensions-edges")
        except BloodHoundError as e:
            if e.status in (403, 404):
                return TRAVERSABLE_EDGES
            raise
        names = [k.get("name") for k in (resp or {}).get("data") or [] if k.get("is_traversable") is True]
        return [name for name in names if isinstance(name, str) and EDGE_KIND_RE.match(name)]

    def _path(self, graph, objectid):
        # rebuild the chain from the start node, cut at the first Tier Zero object
        nodes, edges = graph["nodes"], {edge.get("source"): edge for edge in graph["edges"]}
        key = next((k for k, node in nodes.items() if node.get("objectId") == objectid), None)
        if key is None or key not in edges:
            return None
        hops = []
        while key in nodes and len(hops) <= len(nodes):
            node, edge = nodes[key], edges.get(key)
            hop = {"name": node.get("label"), "objectid": node.get("objectId"),
                   "kind": (node.get("kind") or "").lower() or None, "tier_zero": bool(node.get("isTierZero"))}
            if (hops and hop["tier_zero"]) or edge is None:
                hops.append(dict(hop, edge=None, last_seen=None))
                break
            # collected edges (sessions, ACLs) carry the collection date, computed ones do not
            hop.update(edge=edge.get("kind") or edge.get("label"),
                       last_seen=iso_date((edge.get("properties") or {}).get("lastseen")))
            hops.append(hop)
            key = edge.get("target")
        return {"length": len(hops) - 1, "hops": hops, "text": self._path_text(hops)}

    def _path_text(self, hops):
        # A -[MemberOf]-> B -[AdminTo]-> C (Tier Zero)
        text = hops[0]["name"] or hops[0]["objectid"]
        for hop, nxt in zip(hops, hops[1:]):
            text += f" -[{hop['edge']}]-> {nxt['name'] or nxt['objectid']}"
        return text + (" (Tier Zero)" if hops[-1]["tier_zero"] else "")

    def _check(self, obj, kinds):
        kind, objectid = obj.get("kind"), obj.get("objectid") or ""
        if kind not in kinds:
            raise ValueError(f"only {', '.join(kinds)} objects are supported")
        if not OBJECTID_RE.match(objectid):
            raise ValueError(f"invalid objectid: {objectid!r}")
        return kind, objectid

    def _synced(self, obj, kind, objectid):
        edge, label = SYNCED[kind]
        graph = self.cypher(f"MATCH (n:{KINDS[kind]})-[:{edge}]->(m:{label}) WHERE n.objectid = {quote(objectid)} "
                            f"RETURN m LIMIT 100", include_properties=False)
        items = sorted(({"name": node.get("label"), "objectid": node.get("objectId"), "kind": label.lower(),
                         "tier_zero": node.get("isTierZero"), "collected": True} for node in graph["nodes"].values()),
                       key=lambda i: i["name"] or "")
        if not items and kind == "azuser":
            # synced from an AD domain BloodHound never collected: only its SID is known
            onpremid = (obj.get("properties") or {}).get("onpremid")
            if onpremid is None:
                graph = self.cypher(f"MATCH (n:AZUser) WHERE n.objectid = {quote(objectid)} RETURN n")
                onpremid = next(iter(graph["nodes"].values()), {}).get("properties", {}).get("onpremid")
            if onpremid:
                items = [{"name": None, "objectid": onpremid, "kind": "user", "tier_zero": None, "collected": False}]
        return {"count": len(items), "truncated": False, "items": items}

    def _controllers(self, path, objectid, limit):
        # BloodHound crashes (nil pointer, 9.10.1) on graph mode for an object with no inbound ACL or MemberOf
        # edge (NETWORK SERVICE, IUSR, KEY TRUST...). List mode does not, and a count of 0 means nothing to read.
        page = self.get(path, allow_404=True, limit=1) or {}
        if page.get("count") == 0:
            return {"count": 0, "truncated": False, "tier_zero_holders": 0, "items": []}
        holders, tier_zero = {}, set()
        for source, right, target in self._control_edges(path):
            if str(target.get("objectid")).upper() != objectid.upper():
                continue
            if source.get("isTierZero"):
                tier_zero.add(source.get("objectid"))      # Tier Zero controls everything by design
                continue
            item = holders.setdefault(source.get("objectid"),
                                      dict(self._graph_item(source), default_group=self._default_group(source),
                                           rights=[]))
            if right not in item["rights"]:
                item["rights"].append(right)
        items = sorted(holders.values(), key=lambda i: (not i["default_group"], i["name"] or ""))
        return {"count": len(items), "truncated": len(items) > limit, "tier_zero_holders": len(tier_zero),
                "items": items[:limit]}

    def _controllables(self, path, objectid, limit):
        targets, default_group = {}, set()
        for source, right, target in self._control_edges(path):
            key = target.get("objectid")
            if self._default_group(source):
                default_group.add(key)                     # everyone has this right, not this object
                continue
            item = targets.setdefault(key, dict(self._graph_item(target), rights=[], via=[]))
            if right not in item["rights"]:
                item["rights"].append(right)
            if source.get("name") not in item["via"]:
                item["via"].append(source.get("name"))
        items = sorted(targets.values(), key=lambda i: (not i["tier_zero"], i["kind"] or "", i["name"] or ""))
        return {"count": len(items), "truncated": len(items) > limit,
                "default_group_targets": len(default_group - set(targets)),
                "items": items[:limit]}

    def _control_edges(self, path):
        # graph mode: {"<id>": {"data": node}, "rel_<id>": {"id1", "id2", "label": {"text": edge type}}}
        graph = {key: value for key, value in (self.get(path, allow_404=True, type="graph") or {}).items()
                 if isinstance(value, dict)}
        nodes = {key: value.get("data") or {} for key, value in graph.items() if not key.startswith("rel_")}
        edges = []
        for key, edge in graph.items():
            right = (edge.get("label") or {}).get("text") if key.startswith("rel_") else None
            if right and right != "MemberOf":
                edges.append((nodes.get(edge.get("id1"), {}), right, nodes.get(edge.get("id2"), {})))
        return edges

    def _graph_item(self, node):
        return {"name": node.get("name"), "objectid": node.get("objectid"),
                "kind": (node.get("nodetype") or "").lower() or None, "tier_zero": bool(node.get("isTierZero"))}

    def _default_group(self, node):
        objectid = "-" + str(node.get("objectid") or "").upper()
        return any(objectid.endswith(sid) for sid in DEFAULT_GROUP_SIDS)

    def _relation(self, path, limit):
        items, skip, count = [], 0, 0
        while len(items) < limit:
            page = self.get(path, skip=skip, limit=min(PAGE_SIZE, limit - len(items))) or {}
            data = page.get("data") or []
            count = page.get("count", skip + len(data))
            for item in data:
                all_kinds = item.get("kinds") or []
                kinds = [k for k in all_kinds if k not in ("Base", "AZBase") and not k.startswith("Tag_")]
                # ADLocalGroup comes before Group on a built-in group on some versions (9.3): the AD kind first
                kinds.sort(key=lambda k: k.startswith("ADLocal"))
                items.append({
                    "name": item.get("name"),
                    "objectid": item.get("objectID"),
                    "kind": (kinds[0] if kinds else item.get("label") or "").lower() or None,
                    "tier_zero": "Tag_Tier_Zero" in all_kinds,
                })
            skip += len(data)
            if not data or skip >= count:
                break
        # BloodHound's order changes between calls: Tier Zero first, then kind, then name
        items.sort(key=lambda i: (not i["tier_zero"], i["kind"] or "", i["name"] or ""))
        return {"count": count, "truncated": count > len(items), "items": items}

    def _match_type(self, field, value, term, word, label):
        # names and addresses are searched before the domain: "tom" is in every X@PHANTOM.CORP
        text = str(value or "").lower()
        if field == "name" and label == "Computer" and "." not in term:
            text = text.split(".")[0]                                   # a full name stays whole: srv01.corp.local
        elif field in ("name", "email", "userprincipalname") and "@" in text:
            text = text.rsplit("@", 1)[0]
        if term not in text:
            return None
        if text.rstrip("$") == term:
            return "exact"
        return "word" if word.search(text) else "partial"

    def _exact_in_domains(self, label, name, fqdns):
        if label not in AD_LABELS:
            return None
        if label == "Computer":
            names = [name.rstrip("$").upper() + "." + fqdn for fqdn in fqdns]
        elif name.endswith("$"):
            return None
        else:
            names = [name.upper() + "@" + fqdn for fqdn in fqdns]
        return f"n.name IN [{', '.join(quote(n) for n in names)}]"

    def _bare_name(self, label, value):
        name = value.upper()
        if label == "Computer":
            name = name.rstrip("$")
            return f"(n.name = {quote(name)} OR n.name STARTS WITH {quote(name + '.')})"
        if value.endswith("$"):
            return None
        return f"n.name STARTS WITH {quote(name + '@')}"

    def _domain_fqdns(self, domain):
        # a NetBIOS name is unique in a forest, not across forests: every domain that has it
        if "." in domain:
            return [domain.upper()]
        graph = self.cypher(f"MATCH (d:Domain) WHERE toUpper(d.netbios) = {quote(domain.upper())} RETURN d")
        fqdns = sorted({n["label"].upper() for n in graph["nodes"].values() if n.get("label")})
        if not fqdns:
            raise ValueError(f"unknown NetBIOS domain {domain.upper()}: not collected, or collected without netbios "
                             "(old collector); use name@domain.fqdn")
        return fqdns

    def _find(self, labels, where_for, matched_on):
        results = []
        for label in labels:
            where = where_for(label)
            if where is None:
                continue
            graph = self.cypher(f"MATCH (n:{label}) WHERE {where} RETURN n LIMIT 100")
            found = [dict(self._to_object(node, label), matched_on=matched_on) for node in graph["nodes"].values()]
            results += sorted(found, key=lambda obj: obj["name"] or "")
        return results

    def _to_object(self, node, label):
        props = dict(node.get("properties") or {})
        props.pop("inheritancehashes", None)
        return {
            "name": node.get("label"),
            "objectid": node.get("objectId"),
            "kind": label.lower(),
            "domain": props.get("domain"),
            "tier_zero": node.get("isTierZero"),
            "properties": props,
        }
# ---- end of eyehound.py ----


def objects(eh, args):
    # a name can give several objects (same login in two forests): one result each, never a silent pick
    identifier = args.get("identifier")
    if not identifier:
        raise ValueError("identifier is required")
    found = eh.resolve(identifier, args.get("kind") or None)
    max_objects = arg_to_number(args.get("max_objects")) or 10
    note = ""
    if len(found) > max_objects:
        note = f"\n{len(found) - max_objects} more object(s) match {identifier!r}: use kind, or a full name, to narrow.\n"
        found = found[:max_objects]
    return found, note


def not_found(identifier):
    return CommandResults(readable_output=f"No BloodHound object found for **{identifier}**.")


def short(obj):
    return {k: obj.get(k) for k in ("name", "objectid", "kind", "domain", "tier_zero")}


# items of a list shown in the war room card; the card holds up to `limit` (500) of them in the context
SHOW = 20
# above this many, the hint does not offer to list them all in the war room
LIST_ALL_MAX = 5000


def item_rows(items):
    rows = []
    for i in items:
        row = {"name": i.get("name") or i.get("objectid"), "kind": i.get("kind"), "tier_zero": i.get("tier_zero")}
        if "rights" in i:
            row["rights"] = ", ".join(i["rights"])
        if "via" in i:
            row["via"] = ", ".join(i["via"])
        if i.get("default_group"):
            row["note"] = "large default group"
        rows.append(row)
    return rows


def relation_title(name, rel):
    title = f"{name}: {rel.get('count')}"
    if rel.get("tier_zero_holders"):
        title += f" (+ {rel['tier_zero_holders']} Tier Zero holders, not listed)"
    if rel.get("default_group_targets"):
        title += f" (+ {rel['default_group_targets']} through large default groups, not listed)"
    return title


def relations_markdown(rels, objectid, prefix, show=None):
    # one table per non-empty relation, the empty ones on one line; show caps the rows (the card), None shows all
    md, empty = [], []
    for name, rel in (rels or {}).items():
        if rel.get("error"):
            md.append(f"**{name}**: error, {rel['error']}")
        elif rel.get("skipped"):
            md.append(f"**{name}**: not listed ({rel['skipped']})")
        elif not rel.get("items"):
            counted = rel.get("count") or rel.get("tier_zero_holders") or rel.get("default_group_targets")
            empty.append(relation_title(name, rel) if counted else name)
        else:
            items = rel["items"]
            rows = item_rows(items[:show] if show else items)
            headers = ["name", "kind", "tier_zero"] + [h for h in ("rights", "via", "note") if any(h in r for r in rows)]
            md.append(tableToMarkdown(relation_title(name, rel), rows, headers=headers))
            more = []
            if show and len(items) > show:
                more.append(f"{len(items) - show} more in the context ({prefix}.{name}.items)")
            if rel.get("truncated"):
                more.append(f"all {rel['count']}: `!eyehound-relations identifier={objectid} relations={name} "
                            f"limit={rel['count']}`" if rel["count"] <= LIST_ALL_MAX else
                            f"{rel['count']} in all, too many to list here: see BloodHound")
            if more:
                md.append("... " + ", ".join(more))
    if empty:
        md.append("**Empty**: " + ", ".join(empty))
    return md


def path_line(path):
    if path.get("error"):
        return f"unknown ({path['error']})"
    if path.get("skipped") == "tier_zero":
        return "the object is Tier Zero"
    if path.get("text"):
        return f"`{path['text']}`"
    if path.get("skipped") == "default_group":
        return f"large default group, domain-wide path: `{path.get('default_group_text') or path.get('default_group_via')}`"
    if path.get("default_group_via"):
        return f"only through {path['default_group_via']} (domain-wide, every account has it)"
    return "none" if path.get("exists") is False else "unknown"


def resolve_command(eh, args):
    found = eh.resolve(args.get("identifier"), args.get("kind") or None)
    if not found:
        return not_found(args.get("identifier"))
    with_props = argToBoolean(args.get("properties", "false"))
    outputs = [dict(short(o), matched_on=o["matched_on"], **({"properties": o["properties"]} if with_props else {}))
               for o in found]
    return CommandResults(
        outputs_prefix="EyeHound.Object", outputs_key_field="objectid", outputs=outputs,
        readable_output=tableToMarkdown(f"EyeHound: {len(found)} object(s) for {args.get('identifier')}", outputs,
                                        headers=["name", "kind", "domain", "tier_zero", "matched_on", "objectid"]))


def summary_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    with_identities = argToBoolean(args.get("identities", "true"))
    limit = arg_to_number(args.get("limit")) or 500
    cards = [eh.summary(o, identities=with_identities, timeout=eh.timeout, limit=limit) for o in found]
    return CommandResults(outputs_prefix="EyeHound.Summary", outputs_key_field="objectid", outputs=cards,
                          readable_output="\n".join(card_markdown(c) for c in cards) + note)


def card_markdown(card):
    t0 = " - **Tier Zero**" if card.get("tier_zero") else ""
    md = [f"## {card['name']} ({card['kind']}{', ' + card['domain'] if card.get('domain') else ''}){t0}",
          f"**Path to Tier Zero**: {path_line(card['path_to_tier0'])}",
          f"**Risk flags**: {', '.join(card['risk_flags']) or 'none'}"]
    if card.get("relations"):
        md.append(f"**Relations** (first {SHOW} of each list, Tier Zero first)")
        md += relations_markdown(card["relations"], card["objectid"], "EyeHound.Summary.relations", show=SHOW)
    if card.get("identities") is not None:
        md.append(tableToMarkdown("Other accounts of the person", card["identities"],
                                  headers=["name", "kind", "domain", "confidence", "reason", "tier_zero"]))
    if card.get("related") is not None:
        related = [dict(r, links=", ".join(r["links"]), match_type=r["match"]["type"], match_value=r["match"]["value"])
                   for r in card["related"]]
        md.append(tableToMarkdown("Related objects", related,
                                  headers=["name", "kind", "confidence", "links", "match_type", "match_value"]))
    if card.get("errors"):
        md.append(f"**Errors**: {card['errors']}")
    md.append(f"Data as of {card.get('data_as_of')}")
    return "\n".join(md) + "\n"


def identities_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    outputs, md = [], []
    for o in found:
        if o["kind"] not in ("user", "azuser"):
            md.append(f"**{o['name']}** ({o['kind']}): not an account")
            continue
        identities = [{k: i[k] for k in IDENTITY_ITEM} for i in eh.identities(o)]
        # the incident context merges every run: identifier keeps the results of each search apart
        outputs.append(dict(identifier=args.get("identifier"), **short(o), identities=identities))
        md.append(tableToMarkdown(f"Other accounts of {o['name']} ({o['kind']})", identities,
                                  headers=["name", "kind", "domain", "confidence", "reason", "evidence", "tier_zero"]))
    return CommandResults(outputs_prefix="EyeHound.Identities", outputs_key_field=["identifier", "objectid"],
                          outputs=outputs, readable_output="\n".join(md) + note)


def footprint_command(eh, args):
    found = eh.footprint(args.get("identifier"), args.get("kind") or None,
                         strict=argToBoolean(args.get("strict", "false")), limit=arg_to_number(args.get("limit")) or 200)
    if not found:
        return CommandResults(readable_output=f"No object mentions **{args.get('identifier')}**.")
    outputs = [dict(identifier=args.get("identifier"), **short(o), match_type=o["match_type"], matches=o["matches"])
               for o in found]
    rows = [dict(o, field=o["matches"][0]["field"], value=o["matches"][0]["value"]) for o in outputs]
    return CommandResults(
        outputs_prefix="EyeHound.Footprint", outputs_key_field=["identifier", "objectid"], outputs=outputs,
        readable_output=tableToMarkdown(f"EyeHound: objects that mention {args.get('identifier')}", rows,
                                        headers=["name", "kind", "match_type", "field", "value", "tier_zero"]))


def path_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    outputs, md = [], []
    for o in found:
        r = eh.path_to_tier0(o, timeout=eh.timeout)
        path, default_group = r["path"] or {}, r["default_group_path"] or {}
        flat = {"exists": r["exists"], "scope": r["scope"], "length": path.get("length"), "text": path.get("text"),
                "default_group_via": default_group.get("via"), "default_group_text": default_group.get("text"),
                "skipped": r["skipped"], "error": r["error"]}
        outputs.append(dict(short(o), **flat, path=r["path"], default_group_path=r["default_group_path"]))
        md.append(f"**{o['name']}** ({o['kind']}): {path_line(flat)}")
    return CommandResults(outputs_prefix="EyeHound.Path", outputs_key_field="objectid", outputs=outputs,
                          readable_output="### EyeHound: path to Tier Zero\n" + "\n\n".join(md) + note)


def relations_command(eh, args):
    found, note = objects(eh, args)
    if not found:
        return not_found(args.get("identifier"))
    names = argToList(args.get("relations")) or None
    limit = arg_to_number(args.get("limit")) or 500
    outputs, md = [], []
    for o in found:
        if o["kind"] not in ("user", "computer", "group", "azuser"):
            md.append(f"**{o['name']}** ({o['kind']}): no relation for this kind yet")
            continue
        rels = eh.relations(o, names, limit=limit)
        outputs.append(dict(short(o), relations=rels))
        # the full lists (up to limit): this is where the card's "... more" leads
        md.append(f"## {o['name']} ({o['kind']})")
        md += relations_markdown(rels, o["objectid"], "EyeHound.Relations.relations")
    return CommandResults(outputs_prefix="EyeHound.Relations", outputs_key_field="objectid", outputs=outputs,
                          readable_output="\n".join(md) + note)


COMMANDS = {
    "eyehound-resolve": resolve_command,
    "eyehound-summary": summary_command,
    "eyehound-identities": identities_command,
    "eyehound-footprint": footprint_command,
    "eyehound-path-to-tier0": path_command,
    "eyehound-relations": relations_command,
}


def client(params):
    proxies = handle_proxy()
    credentials = params.get("credentials") or {}
    timeout = arg_to_number(params.get("timeout")) or 60
    return EyeHound(params.get("url"), credentials.get("identifier"), credentials.get("password"),
                    verify=not argToBoolean(params.get("insecure", False)),
                    proxy=proxies.get("https") or proxies.get("http") or None, timeout=timeout)


def main():
    command = demisto.command()
    try:
        eh = client(demisto.params())
        if command == "test-module":
            eh.health()
            return_results("ok")
        elif command in COMMANDS:
            return_results(COMMANDS[command](eh, demisto.args()))
        else:
            raise NotImplementedError(f"command {command} is not implemented")
    except ValueError as e:
        return_error(f"EyeHound: {e}")
    except BloodHoundError as e:
        hint = " Check the URL and the API token." if e.status in (401, 403) else ""
        return_error(f"EyeHound: BloodHound API error: {e}.{hint}", error=e)
    except Exception as e:
        return_error(f"EyeHound: {command} failed: {type(e).__name__}: {e}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
