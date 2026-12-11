"""Offline tests of collector/collect.py: fake SharpHound (tests/fake_sharphound.py) and a fake BloodHound."""
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import zipfile
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "collector"))
import signing  # noqa: E402
import collect  # noqa: E402

collect.POLL = 0.01


class FakeBH:
    def __init__(self, domains=None, failing_ingest=()):
        self.domains = domains or {}
        self.failing = set(failing_ingest)
        self.events = []
        self.base_nodes = True
        self.purging = 0
        self.jobs = {}
        self.analysis = 1
        self.bad_signatures = []
        self.clear_payloads = []
        self.role = "Administrator"
        self.purge_fails = False
        self.hide_purging = False       # a purge too quick to be seen between two polls


def tick(bh):
    """The fake datapipe: a purge takes two calls (status or Cypher) to finish."""
    if not bh.purging:
        return False
    bh.purging -= 1
    if not bh.purging:
        # BloodHound 9.3: the purge cancels every ingest job first, and an analysis always follows
        for job in bh.jobs.values():
            if job["status"] not in (2, 5):
                job["status"] = 3
        bh.analysis += 1
        if bh.purge_fails:              # out of memory: rolled back, idle again, the data still there
            bh.events.append("purge failed")
        else:
            bh.base_nodes = False
            bh.events.append("purged")
    return True


def make_handler(bh):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, data=None):
            body = json.dumps({"data": data}).encode() if data is not None else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def check(self, body):
            want = signing.expected_signature(self.command, self.path, self.headers["RequestDate"], body)
            if self.headers.get("Signature") != want or self.headers.get("Authorization") != f"bhesignature {signing.TOKEN_ID}":
                bh.bad_signatures.append(self.path)
                return False
            return True

        def do_GET(self):
            if not self.check(None):
                return self.reply(401)
            p = self.path
            if p == "/api/v2/available-domains":
                return self.reply(200, [{"type": "active-directory", "name": n, "id": "S-1-5-21-" + n,
                                          "collected": c} for n, c in bh.domains.items()]
                                  + [{"type": "azure", "name": "TENANT", "id": "x", "collected": True}])
            if p == "/api/v2/self":
                return self.reply(200, {"principal_name": "collector", "roles": [{"name": bh.role}]})
            if p == "/api/v2/graphs/source-kinds":
                return self.reply(200, {"kinds": [{"id": 1, "name": "Base"}, {"id": 2, "name": "AZBase"},
                                                  {"id": 0, "name": "Sourceless"}]})
            if p == "/api/v2/datapipe/status":
                status = "purging" if tick(bh) and not bh.hide_purging else "idle"
                busy = any(j["status"] not in (2, 5) for j in bh.jobs.values())
                return self.reply(200, {"status": "ingesting" if busy else status,
                                        "last_complete_analysis_at": f"2026-12-02T10:00:0{bh.analysis}Z"})
            if p.startswith("/api/v2/file-upload?id=eq:"):
                job = bh.jobs[int(p.split(":")[-1])]
                if job["status"] == 6:
                    job["status"] = 7
                elif job["status"] == 7:
                    job["status"] = 5 if job["name"] in bh.failing else 2
                    if all(j["status"] in (2, 5) for j in bh.jobs.values()):
                        bh.analysis += 1
                return self.reply(200, [{"id": job["id"], "status": job["status"], "status_message": "bad file"}])
            self.reply(404)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if not self.check(body):
                return self.reply(401)
            p = self.path
            if p == "/api/v2/clear-database":
                bh.clear_payloads.append(json.loads(body))
                bh.events.append("clear")
                bh.purging = 2
                return self.reply(204)
            if p == "/api/v2/graphs/cypher":
                tick(bh)
                q = json.loads(body)["query"]
                assert q == "MATCH (n:Base) RETURN n LIMIT 1", q
                return self.reply(200, {"nodes": {"1": {}}, "edges": []}) if bh.base_nodes else self.reply(404)
            if p == "/api/v2/file-upload/start":
                job_id = len(bh.jobs) + 1
                bh.jobs[job_id] = {"id": job_id, "status": 0, "name": None}
                bh.events.append(f"start nodes={bh.base_nodes}")
                return self.reply(201, {"id": job_id})
            if p.endswith("/end"):
                bh.jobs[int(p.split("/")[-2])]["status"] = 6
                bh.base_nodes = True
                return self.reply(200, {})
            if p.startswith("/api/v2/file-upload/"):
                assert self.headers["Content-Type"] == "application/zip"
                name = self.headers["X-File-Upload-Name"]
                zipfile.ZipFile(io.BytesIO(body)).testzip()
                bh.jobs[int(p.split("/")[-1])]["name"] = name
                bh.events.append(f"upload {name}")
                return self.reply(202)
            self.reply(404)

    return Handler


def serve(bh):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(bh))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Env:
    """A collector folder (settings, output) and the fake SharpHound's plan."""

    def __init__(self, bh, plan, **settings):
        self.dir = tempfile.mkdtemp(prefix="eh-collector-")
        self.bh = bh
        self.server = serve(bh)
        self.calls = os.path.join(self.dir, "calls.txt")
        self.settings = dict(collect.DEFAULTS, bloodhound_url=f"http://127.0.0.1:{self.server.server_port}",
                             sharphound=[sys.executable, os.path.join(HERE, "fake_sharphound.py")])
        self.settings.update(settings)
        self.plan(plan)

    def plan(self, plan):
        os.environ["FAKE_SH_PLAN"] = json.dumps(plan)
        os.environ["FAKE_SH_CALLS"] = self.calls
        if os.path.exists(self.calls):
            os.remove(self.calls)

    def run(self):
        client = collect.BloodHound(self.settings["bloodhound_url"], signing.TOKEN_ID, signing.TOKEN_KEY)
        out = io.StringIO()
        with redirect_stdout(out):
            c = collect.Collector(self.settings, self.dir, client)
            try:
                code = c.run()
            finally:
                c.log.close()
        return code, out.getvalue(), c

    def sharphound_calls(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [json.loads(line) for line in f]

    def path(self, *parts):
        return os.path.join(self.dir, "output", *parts)

    def files(self, *parts):
        return sorted(os.listdir(self.path(*parts)))

    def close(self):
        self.server.shutdown()
        shutil.rmtree(self.dir, ignore_errors=True)


def test_run_collects_purges_uploads():
    bh = FakeBH()
    env = Env(bh, {"collected": ["CORP.LOCAL", "EMEA.CORP.LOCAL"],
                   "trusts": [["EMEA.CORP.LOCAL", "Bidirectional"], ["PARTNER.LOCAL", "Outbound"],
                              ["OLDLAB.LOCAL", "Disabled"]]})
    try:
        code, out, _ = env.run()
        assert code == collect.OK, out
        assert bh.bad_signatures == [], bh.bad_signatures
        call = env.sharphound_calls()[0]
        assert call[:3] == ["-c", "All", "--recursedomains"] and "--OutputDirectory" in call, call
        # one SharpHound run, the domains in its zip, the trusted ones it could not collect
        assert "collected: CORP.LOCAL, EMEA.CORP.LOCAL" in out and "not collected" in out and "PARTNER.LOCAL" in out
        assert "OLDLAB.LOCAL" not in out, "a disabled trust is not a domain to collect"
        # purge (AD only, selectors never touched), the upload only once BloodHound ran it, then ingest and analysis
        assert bh.clear_payloads == [{"deleteSourceKinds": [1]}], bh.clear_payloads
        assert bh.events[:2] == ["clear", "purged"], bh.events
        assert bh.events[2:] == ["start nodes=False", "upload 20261204120000_BloodHound.zip"], bh.events
        assert all(j["status"] == 2 for j in bh.jobs.values())
        assert "ingested" in out and "analysis done" in out and out.rstrip().endswith("done")
        assert env.files() == ["20261204120000_BloodHound.zip", "cache.bin", "collector.log", "history",
                               "sharphound.log"], env.files()
        assert env.files("history") == []
        assert "Initializing SharpHound" in open(env.path("sharphound.log")).read()
    finally:
        env.close()


def test_next_run_moves_the_last_zips_to_history():
    bh = FakeBH()
    env = Env(bh, {"stamp": "20261204120000"}, purge=False)
    try:
        assert env.run()[0] == collect.OK
        env.plan({"stamp": "20261211120000"})
        code, out, _ = env.run()
        assert code == collect.OK, out
        assert env.files("history") == ["20261204120000_BloodHound.zip"]
        assert "20261211120000_BloodHound.zip" in env.files() and "1 zip(s) of the last run moved" in out
        log = open(env.path("collector.log")).read()
        assert log.count("EyeHound collector") == 2, "one log, appended at every run"
    finally:
        env.close()


def test_without_purge_uploads_at_once():
    bh = FakeBH()
    env = Env(bh, {}, purge=False)
    try:
        code, out, _ = env.run()
        assert code == collect.OK, out
        assert bh.clear_payloads == [] and "purge" not in out
        assert [e for e in bh.events if e.startswith("upload")] == ["upload 20261204120000_BloodHound.zip"]
    finally:
        env.close()


def test_nothing_collected_bloodhound_untouched():
    for plan in ({"fail": True}, {"no_zip": True}, {"collected": []}):
        bh = FakeBH()
        env = Env(bh, plan)
        try:
            code, out, _ = env.run()
            assert code == collect.NOTHING, (plan, out)
            assert bh.clear_payloads == [] and bh.jobs == {} and "BloodHound untouched" in out
            if plan.get("fail"):
                assert "exit 1" in out and "Unable to connect to LDAP" in out
        finally:
            env.close()


def test_purge_of_an_empty_base_waits_for_bloodhound():
    # an empty base looks purged at once: an upload sent then is canceled by BloodHound's purge a moment later.
    # The collector waits for BloodHound to run the purge, not for the data to go
    for hide in (False, True):              # True: the "purging" status is never seen between two polls
        bh = FakeBH()
        bh.base_nodes, bh.hide_purging = False, hide
        env = Env(bh, {})
        try:
            code, out, _ = env.run()
            assert code == collect.OK, out
            assert bh.events.index("purged") < bh.events.index("upload 20261204120000_BloodHound.zip"), bh.events
            assert all(j["status"] == 2 for j in bh.jobs.values()), bh.jobs
            # the analysis after the purge is not the zip's: the run waits for the next one
            assert out.index("ingested") < out.index("analysis done")
        finally:
            env.close()


def test_failed_purge_stops_without_upload():
    bh = FakeBH()
    bh.purge_fails = True
    env = Env(bh, {})
    try:
        code, out, _ = env.run()
        assert code == collect.LOAD_FAILED, out
        assert "the purge failed" in out and "nothing uploaded" in out and "purge failed" in bh.events
        assert not [e for e in bh.events if e.startswith("upload")], bh.events
        assert "20261204120000_BloodHound.zip" in env.files(), "the zip stays for a manual load"
    finally:
        env.close()


def test_ingest_failure():
    bh = FakeBH(failing_ingest={"20261204120000_BloodHound.zip"})
    env = Env(bh, {}, purge=False)
    try:
        code, out, _ = env.run()
        assert code == collect.LOAD_FAILED, out
        assert "LOAD FAILED: ingest failed: bad file" in out
    finally:
        env.close()


def test_timeouts():
    bh = FakeBH()
    env = Env(bh, {"sleep": 2}, purge=False)
    try:
        env.settings["collect_timeout_minutes"] = 0.01      # 0.6 s
        code, out, _ = env.run()
        assert code == collect.NOTHING and "SharpHound stopped after 0.01 min" in out, out
    finally:
        env.close()


def test_read_domains_numeric_directions():
    d = tempfile.mkdtemp()
    try:
        path = os.path.join(d, "x.zip")
        doc = {"data": [{"Properties": {"name": "a.local"}, "Trusts": [
            {"TargetDomainName": "b.local", "TrustDirection": 3}, {"TargetDomainName": "c.local", "TrustDirection": 0},
            {"TargetDomainName": "A.LOCAL", "TrustDirection": 1}]}]}
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("x_domains.json", json.dumps(doc))
        assert collect.read_domains(path) == ({"A.LOCAL"}, ["B.LOCAL"])
    finally:
        shutil.rmtree(d)


def test_relative_sharphound_next_to_the_config():
    d = tempfile.mkdtemp()
    try:
        open(os.path.join(d, "SharpHound.exe"), "w").close()
        c = collect.Collector(dict(collect.DEFAULTS, bloodhound_url="https://x"), d, log=lambda m: None)
        cmd = c.sharphound_command()
        assert cmd[0] == os.path.join(d, "SharpHound.exe") and "--recursedomains" in cmd, cmd
    finally:
        shutil.rmtree(d)


def run_check(settings, base):
    out = []
    code = collect.check(settings, base, out.append)
    return code, "\n".join(out)


def test_check_and_token_from_file():
    bh = FakeBH(domains={"CORP.LOCAL": True})
    env = Env(bh, {}, token_id=signing.TOKEN_ID, token_key=signing.TOKEN_KEY,
              token_id_env="EH_TEST_NO_ID", token_key_env="EH_TEST_NO_KEY")
    try:
        code, out = run_check(env.settings, env.dir)
        assert code == collect.OK, out
        assert "API token from collector.json" in out and "role Administrator" in out and "ready" in out, out
        assert "output folder writable" in out and "SharpHound:" in out, out
        assert signing.TOKEN_KEY not in out
        bh.role = "Read-Only"
        code, out = run_check(env.settings, env.dir)
        assert code == collect.BAD_SETUP and "Administrator needed to purge" in out, out
        code, out = run_check(dict(env.settings, purge=False), env.dir)
        assert code == collect.OK and "source kind" not in out, out
        bh.role = "Administrator"
        # the environment wins over the file
        os.environ["EH_TEST_NO_ID"], os.environ["EH_TEST_NO_KEY"] = "wrong", "d3Jvbmc="
        code, out = run_check(env.settings, env.dir)
        assert "environment (EH_TEST_NO_ID" in out and "HTTP 401" in out and "clock" in out, out
    finally:
        os.environ.pop("EH_TEST_NO_ID", None)
        os.environ.pop("EH_TEST_NO_KEY", None)
        env.close()


def test_check_untrusted_certificate():
    import ssl
    import subprocess
    d = tempfile.mkdtemp()
    bh = FakeBH()
    try:
        cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                        "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                       check=True, capture_output=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(bh))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        settings = dict(collect.DEFAULTS, bloodhound_url=f"https://127.0.0.1:{server.server_port}",
                        token_id=signing.TOKEN_ID, token_key=signing.TOKEN_KEY,
                        token_id_env="EH_TEST_NO_ID", token_key_env="EH_TEST_NO_KEY")
        code, out = run_check(settings, d)
        assert code == collect.BAD_SETUP and "certificate is not trusted" in out and "verify_tls" in out, out
        code, out = run_check(dict(settings, verify_tls=cert), d)
        assert "certificate trusted" in out and "role Administrator" in out, out
        code, out = run_check(dict(settings, verify_tls=False), d)
        assert "certificate not checked" in out and "role Administrator" in out, out
        server.shutdown()
    finally:
        shutil.rmtree(d)


def test_settings():
    d = tempfile.mkdtemp()
    try:
        path = os.path.join(d, "collector.json")

        def load(raw):
            with open(path, "w") as f:
                json.dump(raw, f)
            try:
                return collect.load_settings(path)
            except collect.SetupError as e:
                return str(e)

        url = "https://bh.corp.local"
        s = load({"bloodhound_url": url})
        assert s["purge"] is True and s["output_dir"] == "output" and s["collect_timeout_minutes"] == 0
        assert "unknown setting" in load({"bloodhound_url": url, "domains": {}})
        assert "unknown setting" in load({"bloodhound_url": url, "start_domains": []})
        assert "purge is true or false" in load({"bloodhound_url": url, "purge": "yes"})
        assert "whole number" in load({"bloodhound_url": url, "load_timeout_minutes": -1})
        assert "bloodhound_url" in load({})
        assert load({"bloodhound_url": url, "verify_tls": "ca.pem"})["verify_tls"] == os.path.join(d, "ca.pem")
        with redirect_stdout(io.StringIO()):
            assert collect.main([path, "--nope"]) == collect.BAD_SETUP
    finally:
        shutil.rmtree(d)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
