#!/usr/bin/env python3
"""EyeHound collector: SharpHound CE, then BloodHound CE.

Standalone: one file, Python 3.9+ standard library only. How to use it: README.md next to this file.

    python collect.py [collector.json] [--check]

A run: the zips of the last run go to history/, SharpHound collects the account's domain and every domain reached
through its trusts (--recursedomains), BloodHound's AD data is purged (purge: true), the zip is uploaded, then the
collector waits for the ingest and the analysis.

Smallest collector.json: {"bloodhound_url": "https://bloodhound.corp.local", "token_id": "...", "token_key": "..."}
(or the token in the BH_TOKEN_ID / BH_TOKEN_KEY environment variables, which win), SharpHound.exe next to this file.
Keep collector.json readable by the collector's account only.

Exit codes: 0 loaded, 2 nothing collected (BloodHound untouched), 3 BloodHound load failed, 4 bad settings or
BloodHound unreachable.
"""

import base64
import datetime
import hashlib
import hmac
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile

__version__ = "1.0.0"

DEFAULTS = {
    "bloodhound_url": None,
    "token_id": None,
    "token_key": None,
    "token_id_env": "BH_TOKEN_ID",
    "token_key_env": "BH_TOKEN_KEY",
    "verify_tls": True,
    "sharphound": "SharpHound.exe",
    "collection_methods": "All",
    "sharphound_args": [],
    "purge": True,
    "collect_timeout_minutes": 0,
    "load_timeout_minutes": 0,
    "output_dir": "output",
    "ad_source_kind": "Base",
}

# BloodHound job statuses (cmd/api/src/model/jobs.go, same on 9.3 and 9.10)
JOB_COMPLETE, JOB_PARTIAL = 2, 8
JOB_FAILED = {3: "canceled", 4: "timed out", 5: "failed"}

OK, NOTHING, LOAD_FAILED, BAD_SETUP = 0, 2, 3, 4
POLL = 15


class SetupError(Exception):
    pass


class BloodHoundError(Exception):
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status = status


class Log:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.file = open(path, "a", encoding="utf-8")

    def __call__(self, message):
        line = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {message}"
        print(line, flush=True)
        self.file.write(line + "\n")
        self.file.flush()

    def close(self):
        self.file.close()


class BloodHound:
    """The few BloodHound CE API calls the collector needs (bhesignature auth)."""

    def __init__(self, url, token_id, token_key, verify=True, timeout=300):
        self.url = url.rstrip("/")
        self.token_id = token_id
        self.token_key = token_key
        self.timeout = timeout
        if verify is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif isinstance(verify, str):
            ctx = ssl.create_default_context(cafile=verify)
        else:
            ctx = ssl.create_default_context()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def _headers(self, method, uri, body_digest):
        now = datetime.datetime.now().astimezone().isoformat("T")
        digest = hmac.new(self.token_key.encode(), (method + uri).encode(), hashlib.sha256)
        digest = hmac.new(digest.digest(), now[:13].encode(), hashlib.sha256)
        digest = body_digest(digest.digest())
        return {"User-Agent": f"eyehound-collector/{__version__}",
                "Authorization": f"bhesignature {self.token_id}",
                "RequestDate": now,
                "Signature": base64.b64encode(digest).decode()}

    def request(self, method, uri, body=None, allow_404=False, retries=2):
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            headers = self._headers(method, uri, lambda key: hmac.new(key, data or b"", hashlib.sha256).digest())
            if data is not None:
                headers["Content-Type"] = "application/json"
            try:
                return self._send(urllib.request.Request(self.url + uri, data=data, headers=headers, method=method))
            except urllib.error.HTTPError as e:
                if e.code == 404 and allow_404:
                    return None
                if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise BloodHoundError(e.code, f"{method} {uri}: {e.read().decode(errors='replace')[:300]}") from None
            except (urllib.error.URLError, OSError) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, ssl.SSLError):
                    raise BloodHoundError(0, tls_hint(reason)) from None
                if attempt < retries:
                    time.sleep(2 ** attempt)
                    continue
                raise BloodHoundError(0, f"{method} {uri}: {reason}") from None

    def _send(self, req):
        with self.opener.open(req, timeout=self.timeout) as resp:
            raw = resp.read()
        return json.loads(raw).get("data") if raw else None

    def upload_file(self, job_id, path, name):
        """Streams the zip: the signature is computed over the file read in chunks."""
        uri = f"/api/v2/file-upload/{job_id}"

        def file_digest(key):
            digest = hmac.new(key, None, hashlib.sha256)
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    digest.update(chunk)
            return digest.digest()

        headers = self._headers("POST", uri, file_digest)
        headers.update({"Content-Type": "application/zip", "Content-Length": str(os.path.getsize(path)),
                        "X-File-Upload-Name": name})
        with open(path, "rb") as f:
            try:
                self._send(urllib.request.Request(self.url + uri, data=f, headers=headers, method="POST"))
            except urllib.error.HTTPError as e:
                raise BloodHoundError(e.code, f"POST {uri}: {e.read().decode(errors='replace')[:300]}") from None
            except (urllib.error.URLError, OSError) as e:
                reason = getattr(e, "reason", e)
                raise BloodHoundError(0, tls_hint(reason) if isinstance(reason, ssl.SSLError)
                                      else f"POST {uri}: {reason}") from None

    def source_kind_id(self, name):
        kinds = (self.request("GET", "/api/v2/graphs/source-kinds") or {}).get("kinds") or []
        for kind in kinds:
            if kind.get("name") == name:
                return kind["id"]
        return None

    def has_nodes(self, kind):
        found = self.request("POST", "/api/v2/graphs/cypher",
                             {"query": f"MATCH (n:{kind}) RETURN n LIMIT 1", "include_properties": False},
                             allow_404=True)
        return bool(found and found.get("nodes"))

    def datapipe(self):
        return self.request("GET", "/api/v2/datapipe/status") or {}

    def job(self, job_id):
        jobs = self.request("GET", f"/api/v2/file-upload?id=eq:{job_id}") or []
        return jobs[0] if jobs else None


class Collector:
    def __init__(self, settings, base_dir, client=None, log=None):
        self.s = settings
        self.base = base_dir
        self.out = os.path.join(base_dir, settings["output_dir"])
        self.history = os.path.join(self.out, "history")
        self.log = log or Log(os.path.join(self.out, "collector.log"))
        self.bh = client

    def deadline(self, key):
        minutes = self.s[key]
        return time.monotonic() + minutes * 60 if minutes else float("inf")

    def zips(self):
        return sorted(os.path.join(self.out, f) for f in os.listdir(self.out) if f.lower().endswith(".zip"))

    def to_history(self):
        # the zips of the last run, kept to look back at the AD as it was
        os.makedirs(self.history, exist_ok=True)
        old = self.zips()
        for path in old:
            shutil.move(path, os.path.join(self.history, os.path.basename(path)))
        if old:
            self.log(f"{len(old)} zip(s) of the last run moved to history")

    def sharphound_command(self):
        sharphound = self.s["sharphound"]
        cmd = list(sharphound) if isinstance(sharphound, list) else [sharphound]
        # a scheduled task starts in System32: a relative path is next to collector.json
        if not os.path.isabs(cmd[0]) and os.path.exists(os.path.join(self.base, cmd[0])):
            cmd[0] = os.path.join(self.base, cmd[0])
        return cmd + ["-c", self.s["collection_methods"], "--recursedomains",
                      "--OutputDirectory", os.path.abspath(self.out)] + list(self.s["sharphound_args"])

    def collect(self):
        """Runs SharpHound once. Returns the zip, or None (the reason is logged)."""
        cmd = self.sharphound_command()
        log_path = os.path.join(self.out, "sharphound.log")
        self.log(" ".join(cmd))
        started = time.monotonic()
        try:
            with open(log_path, "w", encoding="utf-8", errors="replace") as out:
                timeout = self.s["collect_timeout_minutes"] * 60 or None
                proc = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                      timeout=timeout)
        except subprocess.TimeoutExpired:
            self.log(f"SharpHound stopped after {self.s['collect_timeout_minutes']} min; {last_lines(log_path)}")
            return None
        except OSError as e:
            self.log(f"cannot run SharpHound: {e}")
            return None
        self.log(f"SharpHound exit {proc.returncode} after {(time.monotonic() - started) / 60:.0f} min")
        zips = self.zips()
        if proc.returncode != 0 or not zips:
            self.log(f"no zip; {last_lines(log_path)}")
            return None
        path = max(zips, key=os.path.getmtime)
        names, trusts = read_domains(path)
        self.log(f"collected: {', '.join(sorted(names)) or 'no domain'}, {os.path.getsize(path) // 1024} KB")
        if trusts:
            self.log(f"trusted but not collected (no way in for this account, or unreachable): {', '.join(trusts)}")
        return path if names else None

    def wait_idle(self, deadline):
        while True:
            status = self.bh.datapipe()
            if status.get("status") == "idle":
                return status
            if time.monotonic() > deadline:
                raise BloodHoundError(0, f"BloodHound still {status.get('status')} after the timeout")
            time.sleep(POLL)

    def purge(self, deadline):
        kind_id = self.bh.source_kind_id(self.s["ad_source_kind"])
        if kind_id is None:
            raise BloodHoundError(0, f"no source kind named {self.s['ad_source_kind']} in BloodHound")
        before = self.wait_idle(deadline).get("last_complete_analysis_at")
        # AD data only (Entra and OpenGraph stay); never deleteAssetGroupSelectors: the Tier Zero tags stay
        self.bh.request("POST", "/api/v2/clear-database", {"deleteSourceKinds": [kind_id]}, retries=0)
        self.log("purge requested, waiting for BloodHound to run it")
        started, purging = time.monotonic(), False
        # BloodHound purges at its next cycle (cancelling every ingest job: nothing may be uploaded before), then
        # always runs an analysis. Wait for that, whatever the data looks like meanwhile: an empty base looks purged
        # before BloodHound has even started
        while True:
            status = self.bh.datapipe()
            purging = purging or status.get("status") == "purging"
            if status.get("status") == "idle" and (purging or status.get("last_complete_analysis_at") != before):
                break
            if time.monotonic() > deadline:
                raise BloodHoundError(0, "the purge did not finish before the timeout")
            time.sleep(POLL)
        if self.bh.has_nodes(self.s["ad_source_kind"]):
            # a failed purge (BloodHound 9.3 on a big Neo4j base: out of memory, all rolled back) only shows in
            # BloodHound's logs: the status goes back to idle, after an analysis, with the data still there
            raise BloodHoundError(0, f"the purge failed after {(time.monotonic() - started) / 60:.0f} min: "
                                     "BloodHound is idle again and the AD data is still there (see BloodHound's "
                                     "logs: 'purging graph data failed'); nothing uploaded")
        self.log(f"purge done in {(time.monotonic() - started) / 60:.0f} min")

    def upload(self, path):
        last = None
        for attempt in range(3):
            try:
                job = self.bh.request("POST", "/api/v2/file-upload/start", retries=0)
                self.bh.upload_file(job["id"], path, os.path.basename(path))
                self.bh.request("POST", f"/api/v2/file-upload/{job['id']}/end", retries=0)
                return job["id"]
            except BloodHoundError as e:
                last = e
                self.log(f"upload attempt {attempt + 1} failed ({e})")
                time.sleep(5 * (attempt + 1))
        raise last

    def load(self, path):
        deadline = self.deadline("load_timeout_minutes")
        if self.s["purge"]:
            self.purge(deadline)
        # taken after the purge: the analysis that follows a purge is not the one of this zip
        before = self.wait_idle(deadline).get("last_complete_analysis_at")
        job_id = self.upload(path)
        self.log(f"uploaded (job {job_id}), waiting for the ingest")
        while True:
            job = self.bh.job(job_id) or {}
            status = job.get("status")
            if status in (JOB_COMPLETE, JOB_PARTIAL):
                self.log("ingested" + (f", PARTIAL: {job.get('status_message')}" if status == JOB_PARTIAL else ""))
                break
            if status in JOB_FAILED:
                raise BloodHoundError(0, f"ingest {JOB_FAILED[status]}: {job.get('status_message')}")
            if time.monotonic() > deadline:
                raise BloodHoundError(0, "ingest not finished before the timeout")
            time.sleep(POLL)
        while True:
            status = self.wait_idle(deadline)
            if status.get("last_complete_analysis_at") != before:
                self.log(f"analysis done ({status.get('last_complete_analysis_at')})")
                return
            if time.monotonic() > deadline:
                raise BloodHoundError(0, "no new analysis before the timeout")
            time.sleep(POLL)

    def run(self):
        self.log(f"EyeHound collector {__version__}")
        self.to_history()
        path = self.collect()
        if not path:
            self.log("nothing collected: BloodHound untouched")
            return NOTHING
        try:
            self.load(path)
        except BloodHoundError as e:
            self.log(f"LOAD FAILED: {e}; the zip stays in {self.out}")
            return LOAD_FAILED
        self.log("done")
        return OK


def tls_hint(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return (f"TLS: BloodHound's certificate is not trusted ({error.verify_message}). Internal CA: set verify_tls "
                "to the path of its certificate (PEM), or false to skip the check")
    return f"TLS: {error}"


def read_domains(path):
    """Domain names and trusted domains from the domains file of a SharpHound zip."""
    names, trusts = set(), []
    with zipfile.ZipFile(path) as z:
        for member in z.namelist():
            if not member.lower().endswith("domains.json"):
                continue
            doc = json.loads(z.read(member).decode("utf-8-sig"))
            for entry in doc.get("data") or []:
                props = entry.get("Properties") or {}
                if props.get("name"):
                    names.add(props["name"].upper())
                for trust in entry.get("Trusts") or []:
                    target = (trust.get("TargetDomainName") or "").upper()
                    # direction: a string on SharpHound CE, a number on old collectors (0 = disabled)
                    if target and trust.get("TrustDirection") not in ("Disabled", 0) and target not in trusts:
                        trusts.append(target)
    return names, [t for t in trusts if t not in names]


def last_lines(path, count=3):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [line.strip() for line in f if line.strip()]
        return " | ".join(lines[-count:]) or "no output"
    except OSError:
        return "no output"


def load_settings(path):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise SetupError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    s = dict(DEFAULTS, **raw)
    if not s["bloodhound_url"]:
        raise SetupError("bloodhound_url is required")
    for key in ("collect_timeout_minutes", "load_timeout_minutes"):
        if not isinstance(s[key], int) or isinstance(s[key], bool) or s[key] < 0:
            raise SetupError(f"{key} is a whole number, 0 or more")
    if not isinstance(s["sharphound_args"], list):
        raise SetupError("sharphound_args is a list")
    if not isinstance(s["purge"], bool):
        raise SetupError("purge is true or false")
    if isinstance(s["verify_tls"], str) and not os.path.isabs(s["verify_tls"]):
        s["verify_tls"] = os.path.join(os.path.dirname(os.path.abspath(path)), s["verify_tls"])
    if not isinstance(s["verify_tls"], (bool, str)):
        raise SetupError("verify_tls is true, false or the path of a CA file")
    return s


def token(settings):
    """(token id, token key, where they come from): the environment wins over the file."""
    env_id, env_key = os.environ.get(settings["token_id_env"]), os.environ.get(settings["token_key_env"])
    if env_id and env_key:
        return env_id, env_key, f"environment ({settings['token_id_env']}, {settings['token_key_env']})"
    if settings["token_id"] and settings["token_key"]:
        return settings["token_id"], settings["token_key"], "collector.json"
    raise SetupError(f"no API token: set token_id and token_key in collector.json, or the environment variables "
                     f"{settings['token_id_env']} and {settings['token_key_env']}")


def client_from(settings):
    token_id, token_key, _ = token(settings)
    return BloodHound(settings["bloodhound_url"], token_id, token_key, verify=settings["verify_tls"])


def check(settings, base, log):
    """Checks everything a run needs, without collecting or changing anything."""
    problems = 0

    def result(ok, what):
        nonlocal problems
        problems += not ok
        log(f"[{'ok' if ok else 'FAIL'}] {what}")
        return ok

    tls = settings["verify_tls"]
    url = settings["bloodhound_url"]
    if url.lower().startswith("https://"):
        if tls is False:
            log("[warn] TLS: certificate not checked (verify_tls false)")
        elif isinstance(tls, str):
            result(os.path.exists(tls), f"TLS: CA file {tls}")
    else:
        log("[warn] TLS: plain http, the token signature travels in clear")
    try:
        token_id, token_key, source = token(settings)
        log(f"[ok] API token from {source}")
        bh = BloodHound(url, token_id, token_key, verify=tls, timeout=30)
        bh.request("GET", "/api/v2/datapipe/status", retries=0)
        result(True, f"BloodHound reached at {url}" + (", certificate trusted" if url.lower().startswith("https://")
                                                       and tls is not False else ""))
        me = bh.request("GET", "/api/v2/self", retries=0) or {}
        roles = [r.get("name") for r in me.get("roles") or []]
        admin = "Administrator" in roles
        result(admin or not settings["purge"], f"token user {me.get('principal_name')}: role "
               f"{', '.join(roles) or 'none'}" + ("" if admin else " (Administrator needed to purge)"))
        status = bh.datapipe()
        log(f"[ok] datapipe {status.get('status')}, last analysis {status.get('last_complete_analysis_at')}")
        if settings["purge"]:
            kind = bh.source_kind_id(settings["ad_source_kind"])
            result(kind is not None, f"source kind {settings['ad_source_kind']}"
                   + (f": id {kind}" if kind is not None else " missing: the purge would stop"))
    except BloodHoundError as e:
        hint = " (token id / key wrong, or the clock of this host is off)" if e.status == 401 else ""
        result(False, f"BloodHound: {e}{hint}")
    except SetupError as e:
        result(False, str(e))

    collector = Collector(settings, base, log=lambda m: None)
    exe = collector.sharphound_command()[0]
    result(os.path.isfile(exe) or shutil.which(exe) is not None, f"SharpHound: {exe}")
    try:
        os.makedirs(collector.out, exist_ok=True)
        probe = os.path.join(collector.out, ".check")
        with open(probe, "w") as f:
            f.write("ok")
        os.remove(probe)
        result(True, f"output folder writable: {collector.out}")
    except OSError as e:
        result(False, f"output folder {collector.out}: {e}")
    log("ready" if not problems else f"{problems} problem(s)")
    return OK if not problems else BAD_SETUP


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    flags = {a for a in argv if a.startswith("--")}
    if flags - {"--check"} or len(args) > 1:
        print(__doc__)
        return BAD_SETUP
    config = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                               "collector.json"))
    try:
        settings = load_settings(config)
    except (OSError, ValueError, SetupError) as e:
        print(f"settings {config}: {e}", file=sys.stderr)
        return BAD_SETUP
    base = os.path.dirname(config)
    try:
        if "--check" in flags:
            return check(settings, base, lambda m: print(m, flush=True))
        collector = Collector(settings, base, client_from(settings))
        try:
            return collector.run()
        finally:
            collector.log.close()
    except (SetupError, BloodHoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return BAD_SETUP


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
