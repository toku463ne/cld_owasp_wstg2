"""ZAP run as a worker job (zap_run.py), with a fake `docker` on PATH: nothing is started or contacted."""

import dataclasses
import json
import os
import stat
import sys
import threading
import time

import pytest
import yaml

from conftest import ADMIN_PW, GUEST_PW, csrf_of, login
from test_zap import ANON_HTML, BASE, entry, form_login_entries, report_json, world  # noqa: F401 (fixture)
from wstg import catalog as catmod
from wstg import runner as rmod
from wstg import tags as tagmod
from wstg import targets as tm
from wstg import users
from wstg import zap_parts, zap_report, zap_run, zap_session, zapgen
from wstg.web import create_app

SECRET = "Pa55-w0rd-for-scan"

FAKE = r'''#!PYTHON
import json, os, pathlib, sys, time
here = pathlib.Path(__file__).resolve().parent
conf = json.loads((here / "fake.json").read_text())
args = sys.argv[1:]
with open(here / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": args, "user": os.environ.get("ZAP_USER"), "password": os.environ.get("ZAP_PASS"),
                        "cookie": os.environ.get("ZAP_SESSION_COOKIE")}) + "\n")
if args[0] == "image":
    sys.exit(0 if conf.get("image", True) else 1)
if args[0] in ("stop", "kill"):
    (here / "stopped").write_text(args[0])
    sys.exit(0)
if args[0] == "rm":
    sys.exit(0)
if args[0] == "inspect":
    print("true" if conf.get("mode") == "oom" else "false")
    sys.exit(0)
if args[0] == "run":
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "-v"]
    work = pathlib.Path(mounts[0].split(":")[0])
    print("ZAP starting; user", os.environ.get("ZAP_USER"), "password", os.environ.get("ZAP_PASS"),
          "cookie", os.environ.get("ZAP_SESSION_COOKIE"), flush=True)
    assert (work / "plan.yaml").is_file()
    plan = (work / "plan.yaml").read_text()
    mode = conf.get("mode", "ok")
    if "type: export" in plan:                       # a run in parts: the discovery
        out = next(pathlib.Path(m.split(":")[0]) for m in mounts if ":/zap/out:" in m)
        if conf.get("discovery", "ok") == "ok":
            (out / "discovered.har").write_text(pathlib.Path(conf["export"]).read_text())
        print("discovery done", flush=True)
        sys.exit(0)
    if "type: import" in plan:                       # a run in parts: one part
        part = next(m for m in mounts if ":/zap/in/part.har:" in m)
        assert part.endswith(":ro")
        with open(here / "parts.jsonl", "a") as f:
            f.write(json.dumps({"work": work.name, "har": pathlib.Path(part.split(":")[0]).read_text()}) + "\n")
        mode = conf.get("parts", {}).get(work.name, mode)
    if mode == "ok":
        # like ZAP, the report carries the requests as sent: the session cookie / login included
        sent = "Cookie: " + (os.environ.get("ZAP_SESSION_COOKIE") or "none")
        login = "Authorization: Basic " + (os.environ.get("ZAP_PASS") or "none")
        doc = json.loads(pathlib.Path(conf["report"]).read_text())
        for a in doc["site"][0]["alerts"]:
            for i in a["instances"]:
                i["request-header"] = f"GET {i['uri']} HTTP/1.1\r\nHost: www.example.com\r\n{sent}\r\n{login}\r\n"
        (work / "reports" / "zap-full.json").write_text(json.dumps(doc))
        (work / "reports" / "zap-full.html").write_text(f"<html><pre>GET / HTTP/1.1\n{sent}\n</pre>report "
                                                        f"{os.environ.get('ZAP_PASS') or ''}</html>")
        print("Automation plan succeeded", flush=True)
        sys.exit(0)
    if mode == "hang":
        for _ in range(600):
            if (here / "stopped").exists():
                sys.exit(143)
            time.sleep(0.1)
        sys.exit(1)
    if mode == "noreport":
        print("Job report failed", flush=True)
        sys.exit(1)
    if mode in ("oom", "killed"):
        sys.exit(137)
sys.exit(2)
'''


EXPORT_SECRET = "zap-sent-cookie-5e4d3c"


def _x(method, path, **kw):
    from test_zap import entry
    return entry(method, f"{BASE}{path}", headers=[{"name": "Cookie", "value": f"SID={EXPORT_SECRET}"},
                                                   {"name": "Accept", "value": "*/*"}], **kw)


# what the fake ZAP discovery exports: 5 requests in scope (two /shop, two /account, one /), one
# duplicate, the login POST, a logout link, another host
EXPORT_ENTRIES = [
    _x("GET", "/"), _x("GET", "/shop/a?id=1"), _x("GET", "/shop/a?id=2"), _x("GET", "/shop/b"),
    _x("GET", "/account/profile"),
    _x("POST", "/account/update", mime="application/x-www-form-urlencoded", text="name=x",
       params=[{"name": "name", "value": "x"}]),
    _x("POST", "/login", mime="application/x-www-form-urlencoded", text="email=a&password=b",
       params=[{"name": "email", "value": "a"}, {"name": "password", "value": "b"}]),
    _x("GET", "/logout"),
    {"request": {"method": "GET", "url": "https://other.example.net/x", "headers": []}, "response": {}},
]


def _dead():
    """A dead cookie: the same login page with it as without it."""
    return {**_obs(in_marker=False, out_marker=True, login_form=True), "similarity": 1.0}


def _obs(**w):
    """Observations of zap_session.probe: logged in unless overridden."""
    base = {"status": 200, "error": "", "length": 100, "location": "", "in_marker": False, "out_marker": False,
            "login_form": False, "to_login": False}
    return {"url": BASE, "with": {**base, "in_marker": True, **w},
            "without": {**base, "login_form": True}, "similarity": 0.2}


@pytest.fixture(autouse=True)
def fake_session_probe(monkeypatch):
    """The session check never leaves the test: the child process is replaced; `calls` records what it got."""
    class Probe:
        obs = _obs()
        calls = []
        script = []            # answers used first, one per check

    def child(url, cookie, markers, env):
        Probe.calls.append({"url": url, "cookie": cookie, "markers": markers, "env": env})
        obs = Probe.script.pop(0) if Probe.script else Probe.obs
        if isinstance(obs, Exception):
            raise obs
        return obs
    monkeypatch.setattr(zap_session, "_child", child)
    return Probe


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    bin_ = tmp_path / "fakebin"
    bin_.mkdir()
    exe = bin_ / "docker"
    exe.write_text(FAKE.replace("PYTHON", sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    rep = tmp_path / "report.json"
    rep.write_bytes(report_json())
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    run_dir = tmp_path / "xdg"
    run_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run_dir))

    class Fake:
        dir = bin_

        def set(self, **kw):
            conf = json.loads((bin_ / "fake.json").read_text())
            conf.update(kw)
            (bin_ / "fake.json").write_text(json.dumps(conf))

        def calls(self):
            p = bin_ / "calls.jsonl"
            return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

        def runs(self):
            return [c for c in self.calls() if c["argv"][0] == "run"]

        def parts(self):
            p = bin_ / "parts.jsonl"
            return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
    exp = tmp_path / "export.har"
    exp.write_text(json.dumps({"log": {"entries": EXPORT_ENTRIES}}))
    (bin_ / "fake.json").write_text(json.dumps({"mode": "ok", "report": str(rep), "export": str(exp)}))
    return Fake()


def approve(world, login=True):
    if login:
        world["add_har"](form_login_entries(), [entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    p = zapgen.generate(world["cfg"], world["db"], world["store"], world["t"], "admin")
    zapgen.approve(world["db"], world["t"], p["id"], p["sha256"], "admin")
    return p


def runner(world):
    return rmod.Runner(world["cfg"], world["db"], catmod.load(), world["store"])


def run_now(r, job):
    assert r.claim(job) == job
    return r.run_job(job)


# ---- the docker command ------------------------------------------------------------------

def test_argv_carries_no_secret_and_limits_memory(world):
    cfg = dataclasses.replace(world["cfg"], http_proxy="http://127.0.0.1:8080", zap_memory="4g")
    argv = zap_run.build_argv(cfg, 7, world["cfg"].evidence_root / "w", ("www.example.com", "203.0.113.10"),
                              kind="login")
    s = " ".join(argv)
    assert argv[:3] == ["docker", "run", "--name"] and "--rm" not in argv and "wstg-zap-7" in argv
    assert "--memory 4g --memory-swap 4g" in s
    assert "-e ZAP_USER -e ZAP_PASS" in s and "ZAP_PASS=" not in s and "ZAP_SESSION_COOKIE" not in s
    sess = zap_run.build_argv(cfg, 7, world["cfg"].evidence_root / "w", ("", ""), kind="session")
    assert "ZAP_SESSION_COOKIE" in sess and "ZAP_USER" not in sess and "--add-host" in sess   # proxy only
    assert "--add-host www.example.com:203.0.113.10" in s
    assert "--add-host host.docker.internal:host-gateway" in s
    assert "network.connection.httpProxy.host=host.docker.internal" in s
    assert "network.connection.httpProxy.port=8080" in s
    assert argv[argv.index("zap.sh") - 1] == cfg.zap_image
    assert argv[argv.index("zap.sh"):argv.index("zap.sh") + 4] == ["zap.sh", "-cmd", "-autorun", "/zap/wrk/plan.yaml"]
    assert zap_run._heap("4g") == "-Xmx2457m"


def test_proxy_with_credentials_is_refused():
    with pytest.raises(zap_run.ZapRunError, match="credentials"):
        zap_run.proxy_args("http://u:p@proxy.example.com:3128")
    d, z = zap_run.proxy_args("http://proxy.example.com:3128")
    assert d == [] and "network.connection.httpProxy.host=proxy.example.com" in z


# ---- preconditions -----------------------------------------------------------------------

def test_enqueue_needs_every_precondition(world, fake_docker):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    cat = catmod.load()
    with pytest.raises(zap_run.ZapRunError, match="agree"):
        zap_run.enqueue(cfg, db, cat, t, "admin", agree=False)
    with pytest.raises(zap_run.ZapRunError, match="no approved"):
        zap_run.enqueue(cfg, db, cat, t, "admin", agree=True)
    approve(world)
    with pytest.raises(zap_run.ZapRunError, match="password"):
        zap_run.enqueue(cfg, db, cat, t, "admin", agree=True)
    fake_docker.set(image=False)
    with pytest.raises(zap_run.ZapRunError, match="not pulled"):
        zap_run.enqueue(cfg, db, cat, t, "admin", agree=True, user="scan", password=SECRET)
    fake_docker.set(image=True)
    # The scope changed after approval: generate and approve again.
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443,8443", base_url=BASE,
                    authorization_ref="TEST-1", valid_from=tm.get_scope(db, t).valid_from,
                    valid_until=tm.get_scope(db, t).valid_until, actor="test")
    with pytest.raises(zap_run.ZapRunError, match="scope record changed"):
        zap_run.enqueue(cfg, db, cat, t, "admin", agree=True, user="scan", password=SECRET)


def test_origin_must_be_authorized(world, fake_docker):
    db, t = world["db"], world["t"]
    approve(world, login=False)
    tagmod.create(db, t, "origin", "admin")
    tagmod.set_origin(db, t, "origin", "203.0.113.10", {"203.0.113.10"}, "admin")
    world["store"].select_tag(t, "origin", "admin")
    approve(world, login=False)
    with pytest.raises(zap_run.ZapRunError, match="not an authorized origin"):
        zap_run.check(world["cfg"], db, t)
    s = tm.get_scope(db, t)
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443", base_url=BASE,
                    authorization_ref="TEST-1", valid_from=s.valid_from, valid_until=s.valid_until, actor="test",
                    origin_ips="203.0.113.10")
    assert zap_run.check(world["cfg"], db, t)["add_host"] == ("www.example.com", "203.0.113.10")


# ---- a run -------------------------------------------------------------------------------

def _tree_text(root):
    out = []
    for p in root.rglob("*"):
        if p.is_file():
            out.append(p.read_bytes().decode("utf-8", "replace"))
    return "\n".join(out)


def test_complete_run_stores_and_imports_and_leaks_no_secret(world, fake_docker):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    approve(world)
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, user="scanuser", password=SECRET)
    cred = zap_run._cred_path(job)
    assert cred.is_file() and stat.S_IMODE(cred.stat().st_mode) == 0o600
    assert stat.S_IMODE(cred.parent.stat().st_mode) == 0o700
    assert run_now(runner(world), job) == "done"
    assert not cred.exists()                                            # read once, deleted
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "complete" and "7 alert instance(s)" in item["message"]
    v = world["store"].load(t.name, "zap-report")
    names = {i.file for i in v.items}
    assert {"zap.log", "plan.yaml", "reports/zap-full.json", "reports/zap-full.html"} <= names
    assert not (v.path / ".home").exists()
    assert (v.path / "plan.yaml").read_text() == zapgen.approved_yaml(db, t)[0]
    assert "********" in (v.path / "zap.log").read_text()
    # The credentials reached docker's environment, and nothing else.
    run = fake_docker.runs()[0]
    assert run["password"] == SECRET and run["user"] == "scanuser"
    assert SECRET not in " ".join(run["argv"])
    assert SECRET not in _tree_text(cfg.evidence_root)
    dump = "\n".join(db.connect().iterdump())
    assert SECRET not in dump
    assert zap_report.by_test(db, t)["WSTG-INPV-05"]["alerts"] == 1
    assert zap_report.latest_report(db, t)["evidence_ver"] == v.version


def test_stop_stops_the_container_and_never_completes(world, fake_docker):
    db, t = world["db"], world["t"]
    approve(world, login=False)
    fake_docker.set(mode="hang")
    job = zap_run.enqueue(world["cfg"], db, catmod.load(), t, "admin", agree=True)
    r = runner(world)
    assert r.claim(job) == job
    th = threading.Thread(target=r.run_job, args=(job,))
    th.start()
    for _ in range(100):
        if fake_docker.runs():
            break
        time.sleep(0.1)
    zap_run.cancel(db, job, "admin")
    th.join(timeout=60)
    assert not th.is_alive()
    assert (fake_docker.dir / "stopped").read_text() == "stop"
    assert db.one("SELECT status FROM jobs WHERE id = ?", (job,))["status"] == "cancelled"
    assert rmod.job_items(db, job)[0]["status"] == "cancelled"
    assert world["store"].load(t.name, "zap-report") is None             # a failed version: latest not moved


def test_timeout_and_missing_report_fail(world, fake_docker):
    approve(world, login=False)
    world["cfg"] = dataclasses.replace(world["cfg"], zap_timeout=1)
    fake_docker.set(mode="hang")
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "failed" and "timed out after 1 s" in item["message"]
    (fake_docker.dir / "stopped").unlink()
    fake_docker.set(mode="noreport")
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "failed" and "no JSON report" in item["message"]
    assert world["store"].load(world["t"].name, "zap-report") is None


@pytest.mark.parametrize("mode,words", [("oom", "out of memory: the container went over its 4g limit"),
                                        ("killed", "killed with SIGKILL (exit code 137)")])
def test_killed_run_says_why_and_removes_the_container(world, fake_docker, mode, words):
    approve(world, login=False)
    fake_docker.set(mode=mode)
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "failed" and words in item["message"] and item["exit_code"] == 137
    calls = [c["argv"] for c in fake_docker.calls()]
    assert any(a[0] == "inspect" for a in calls)
    assert calls[-1][:2] == ["rm", "-f"] and f"wstg-zap-{job}" in calls[-1]


def test_worker_checks_again_before_it_starts(world, fake_docker):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    approve(world)
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, user="scan", password=SECRET)
    approve(world, login=False)                      # another plan approved while the job waited
    run_now(runner(world), job)
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "refused" and "changed since the run was queued" in item["message"]
    assert not fake_docker.runs()
    assert not zap_run._cred_path(job).exists()


def test_lost_credentials_fail_the_run(world, fake_docker):
    approve(world)
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True,
                          user="scan", password=SECRET)
    zap_run.drop_credentials(job)                    # e.g. the host restarted: the RAM folder is empty
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "failed" and "credentials are gone" in item["message"]
    assert not fake_docker.runs()


def test_cancel_before_start_drops_the_credentials(world, fake_docker):
    approve(world)
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True,
                          user="scan", password=SECRET)
    zap_run.cancel(world["db"], job, "admin")
    assert not zap_run._cred_path(job).exists()


def test_recover_stops_an_orphaned_container(world, fake_docker):
    approve(world, login=False)
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    zap_run.recover_containers(world["db"], [job])
    assert any(c["argv"][:1] == ["stop"] and f"wstg-zap-{job}" in c["argv"] for c in fake_docker.calls())


# ---- web ---------------------------------------------------------------------------------

def test_web_run_and_stop(world, fake_docker):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    users.add(db, "guest", GUEST_PW, "guest", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin, guest = app.test_client(), app.test_client()
    login(admin, "admin", ADMIN_PW)
    login(guest, "guest", GUEST_PW)
    approve(world)
    base = "/t/www.example.com/scanners/zap"
    page = admin.get(base).get_data(as_text=True)
    assert page.index("3. Run ZAP") < page.index("4. ZAP report") < page.index("5. Alert filters") and 'name="zap_pass"' in page
    assert guest.post(base + "/run", data={"csrf": csrf_of(guest), "agree": "1"}).status_code == 403
    tok = csrf_of(admin)
    admin.post(base + "/run", data={"csrf": tok, "zap_user": "scan", "zap_pass": SECRET})
    assert zap_run.active(db, world["t"]) is None                      # no agreement: not queued
    admin.post(base + "/run", data={"csrf": tok, "agree": "1", "zap_user": "scan", "zap_pass": SECRET})
    job = zap_run.active(db, world["t"])
    assert job and job["status"] == "queued" and job["zap_config"]
    page = admin.get(base).get_data(as_text=True)
    assert 'http-equiv="refresh"' in page and "Stop" in page and SECRET not in page
    assert guest.post(f"{base}/run/{job['id']}/stop", data={"csrf": csrf_of(guest)}).status_code == 403
    admin.post(f"{base}/run/{job['id']}/stop", data={"csrf": tok})
    assert db.one("SELECT status FROM jobs WHERE id = ?", (job["id"],))["status"] == "cancelled"
    assert not zap_run._cred_path(job["id"]).exists()
    assert SECRET not in "\n".join(db.connect().iterdump())


# ---- the session of a person's login (CAPTCHA) -------------------------------------------

SESSION_VALUE = "sess-9f8e7d6c5b4a"
CSRF_VALUE = "csrf-0a1b2c3d"


def session_world(world, *, state=True, expired=False):
    from test_zap import har
    # the real template: its replacer rules are what the session check reads
    world["cfg"] = dataclasses.replace(world["cfg"], zap_template=str(zapgen.DEFAULT_TEMPLATE))
    entries = form_login_entries([("g-recaptcha-response", "x")])
    files = {"items/001-user-20260101-1200.har": har(entries)}
    if state:
        exp = time.time() - 60 if expired else -1
        files["items/002-storage-state-user-20260101-1200.json"] = json.dumps({"cookies": [
            {"name": "SID", "value": SESSION_VALUE, "domain": "www.example.com", "path": "/", "expires": exp,
             "secure": True},
            {"name": "XSRF", "value": CSRF_VALUE, "domain": ".example.com", "path": "/", "expires": exp},
            {"name": "other", "value": "zzzzzzzz", "domain": "other.example.net", "path": "/", "expires": -1}]})
    world["add"]("har-browse", files, [__import__("wstg.evidence", fromlist=["Item"]).Item("file", k, "", 0)
                                        for k in files])
    p = zapgen.generate(world["cfg"], world["db"], world["store"], world["t"], "admin")
    assert p["plan"]["draft"]["auth"]["method"] == "session"
    zapgen.approve(world["db"], world["t"], p["id"], p["sha256"], "admin")
    return p


def test_capture_session_reads_the_storage_state(world):
    p = session_world(world)
    cookie, info = zap_run.capture_session(world["cfg"], world["db"], world["t"], p)
    assert cookie == f"SID={SESSION_VALUE}; XSRF={CSRF_VALUE}"            # only cookies for the target
    assert info["role"] == "user" and info["cookies"] == 2 and not info["logged_out"]


def test_capture_session_without_a_valid_cookie(world):
    session_world(world, expired=True)
    with pytest.raises(zap_run.ZapRunError, match="still valid"):
        zap_run.capture_session(world["cfg"], world["db"], world["t"])


def test_clean_cookie():
    assert zap_run.clean_cookie("Cookie: a=1; b=2 ") == "a=1; b=2"
    for bad in ("", "nocookie", "a=1\r\nX-Evil: 1", "a=" + "x" * 9000):
        with pytest.raises(zap_run.ZapRunError):
            zap_run.clean_cookie(bad)


@pytest.mark.parametrize("from_capture", [True, False])
def test_session_run_passes_the_cookie_as_env_only(world, fake_docker, from_capture):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    session_world(world)
    with pytest.raises(zap_run.ZapRunError, match="name=value"):
        zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True)
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True,
                          cookie="" if from_capture else f"Cookie: SID={SESSION_VALUE}; XSRF={CSRF_VALUE}",
                          cookie_from_capture=from_capture)
    assert run_now(runner(world), job) == "done"
    assert rmod.job_items(db, job)[0]["status"] == "complete"
    run = fake_docker.runs()[0]
    assert run["cookie"] == f"SID={SESSION_VALUE}; XSRF={CSRF_VALUE}" and run["user"] is None
    assert "ZAP_SESSION_COOKIE" in run["argv"] and SESSION_VALUE not in " ".join(run["argv"])
    for secret in (SESSION_VALUE, CSRF_VALUE):
        assert secret not in _tree_text(cfg.evidence_root / t.name / "zap-report")
        assert secret not in (zap_run.log_path(cfg, t, job)).read_text()
        assert secret not in "\n".join(db.connect().iterdump())
    assert not zap_run._cred_path(job).exists()


def test_session_run_page_shows_the_capture_not_the_value(world, fake_docker):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin = app.test_client()
    login(admin, "admin", ADMIN_PW)
    session_world(world)
    page = admin.get("/t/www.example.com/scanners/zap").get_data(as_text=True)
    assert "Next step:" in page and "Browser capture</a>" in page and "From the latest browser capture" in page
    assert 'name="zap_cookie"' in page and "role <b>user</b>" in page and 'name="zap_pass"' not in page
    assert SESSION_VALUE not in page and CSRF_VALUE not in page
    admin.post("/t/www.example.com/scanners/zap/run", data={"csrf": csrf_of(admin), "agree": "1",
                                                          "cookie_source": "capture"})
    job = zap_run.active(db, world["t"])
    assert job and job["status"] == "queued"
    assert SESSION_VALUE not in "\n".join(db.connect().iterdump())


# ---- the session check before ZAP starts ---------------------------------------------------

def test_dead_session_is_refused_before_zap_starts(world, fake_docker, fake_session_probe):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    p = session_world(world)
    fake_session_probe.obs = _dead()
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "failed" and "logged-out marker" in item["message"] and "ZAP was not started" in item["message"]
    assert fake_docker.runs() == []                                   # no container
    call = fake_session_probe.calls[0]
    assert call["url"] == p["plan"]["draft"]["auth"]["loginPageUrl"]
    assert call["cookie"] == f"SID={SESSION_VALUE}; XSRF={CSRF_VALUE}"
    assert call["markers"]["logged_out"] == p["plan"]["draft"]["auth"]["logged_out_marker"]
    assert SESSION_VALUE not in item["message"] and SESSION_VALUE not in "\n".join(db.connect().iterdump())


def test_run_anyway_skips_the_check_and_records_it(world, fake_docker, fake_session_probe):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    session_world(world)
    fake_session_probe.obs = _dead()
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True, parts=False,
                          session_check=False)
    assert run_now(runner(world), job) == "done"
    assert rmod.job_items(db, job)[0]["status"] == "complete" and fake_session_probe.calls == []
    meta = json.loads(next((cfg.evidence_root / t.name / "zap-report").glob("v*/meta.json")).read_text())
    assert meta["session_check"] == "skipped"


def test_unknown_check_runs_and_says_so(world, fake_docker, fake_session_probe):
    cfg, db, t = world["cfg"], world["db"], world["t"]
    session_world(world)
    fake_session_probe.obs = RuntimeError("timed out")
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True, parts=False)
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "complete" and "session check unknown" in item["message"]


def test_login_plan_is_not_checked(world, fake_docker, fake_session_probe):
    approve(world)
    job = zap_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True,
                          user="scan", password=SECRET)
    assert run_now(runner(world), job) == "done" and fake_session_probe.calls == []


def test_check_session_button(world, fake_docker, fake_session_probe):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    users.add(db, "guest", GUEST_PW, "guest", actor="test")
    session_world(world)
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin = app.test_client()
    login(admin, "admin", ADMIN_PW)
    page = admin.get("/t/www.example.com/scanners/zap").get_data(as_text=True)
    assert "Check session</button>" in page and 'name="skip_session_check"' in page
    r = admin.post("/t/www.example.com/scanners/zap/session-check",
                   data={"csrf": csrf_of(admin), "cookie_source": "capture"}, follow_redirects=True)
    text = r.get_data(as_text=True)
    assert "session check logged-in" in text and SESSION_VALUE not in text
    assert zap_run.active(db, world["t"]) is None                     # no job, no scan
    fake_session_probe.obs = _obs(in_marker=False, to_login=True, location=f"{BASE}/login")
    r = admin.post("/t/www.example.com/scanners/zap/session-check",
                   data={"csrf": csrf_of(admin), "cookie_source": "paste", "zap_cookie": "SID=x"},
                   follow_redirects=True)
    assert "session check logged-out" in r.get_data(as_text=True) and fake_session_probe.calls[-1]["cookie"] == "SID=x"
    guest = app.test_client()
    login(guest, "guest", GUEST_PW)
    r = guest.post("/t/www.example.com/scanners/zap/session-check", data={"csrf": csrf_of(guest)})
    assert r.status_code == 403


# ---- a run in parts ------------------------------------------------------------------------

def _parts_cfg(world, **kw):
    world["cfg"] = dataclasses.replace(world["cfg"], zap_part_size=2, **kw)


def _tree(root):
    return "\n".join(p.read_text(errors="replace") for p in root.rglob("*") if p.is_file()) if root.exists() else ""


def test_derived_plans_keep_the_approved_scope():
    from test_zap import BASE as _  # noqa: F401
    text = zapgen.DEFAULT_TEMPLATE.read_text()
    draft = {"target": "www.example.com", "tag": "", "inputs": {}, "auth": {"method": "session", "warnings": []},
             "urls": [f"{BASE}/"], "include": [r"^https://www\.example\.com/.*"], "exclude": [],
             "tech": {"exclude": {}, "detected": {}, "unknown": []}, "filters": []}
    plan = zapgen.render(draft, text)
    disc, part = (yaml.safe_load(x) for x in zap_parts.derive(plan))
    full = yaml.safe_load(plan)
    assert disc["env"] == full["env"] == part["env"]
    dtypes, ptypes = [j["type"] for j in disc["jobs"]], [j["type"] for j in part["jobs"]]
    assert dtypes == ["replacer", "passiveScan-config", "spider", "spiderAjax", "passiveScan-wait", "export"]
    assert ptypes == ["replacer", "passiveScan-config", "import", "passiveScan-wait", "activeScan", "report", "report"]
    assert disc["jobs"][-1]["parameters"]["fileName"] == "/zap/out/discovered.har"
    assert part["jobs"][2]["parameters"] == {"type": "har", "fileName": "/zap/in/part.har"}
    assert [j for j in part["jobs"] if j["type"] == "activeScan"] == [j for j in full["jobs"] if j["type"] == "activeScan"]
    with pytest.raises(zap_parts.ZapPartsError, match="spider"):
        zap_parts.derive("jobs: [{type: activeScan}]")


def test_plan_parts_filters_slims_and_groups():
    parts = zap_parts.plan_parts(EXPORT_ENTRIES + EXPORT_ENTRIES[1:2], [r"^https://www\.example\.com/.*"],
                                 [".*/logout.*"], size=2, login_url=f"{BASE}/login")
    urls = [e["request"]["url"] for p in parts for e in p["entries"]]
    assert sorted(urls) == sorted([f"{BASE}/", f"{BASE}/shop/a?id=1", f"{BASE}/shop/b", f"{BASE}/account/profile",
                                   f"{BASE}/account/update"])            # id=2 is a duplicate of id=1
    assert all(len(p["entries"]) <= 2 for p in parts)
    assert [p["label"] for p in parts] == ["/", "/account", "/shop"]
    text = json.dumps(parts)
    assert EXPORT_SECRET not in text and '"Accept"' in text and "password" not in text


def test_merge_reports_joins_the_same_alert():
    a = json.loads(report_json())
    merged = json.loads(zap_parts.merge_reports([json.dumps(a).encode(), json.dumps(a).encode()]))
    n = sum(len(x["instances"]) for s in a["site"] for x in s["alerts"])
    assert sum(len(x["instances"]) for s in merged["site"] for x in s["alerts"]) == 2 * n
    assert len(merged["site"]) == len(a["site"])
    assert zap_report.parse(json.dumps(merged).encode())["instances"]


def test_session_run_in_parts_end_to_end(world, fake_docker, fake_session_probe):
    session_world(world)
    _parts_cfg(world)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    assert db.one("SELECT zap_parts FROM jobs WHERE id = ?", (job,))["zap_parts"] == 1
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "complete" and "parts done" in item["message"], item["message"]
    camp = zap_parts.latest_campaign(db, t)
    n = len(camp["parts"])
    assert camp["status"] == "done" and camp["done"] == n >= 2 and camp["evidence_ver"] == item["version"]
    assert len(fake_docker.runs()) == 1 + n                                       # discovery + one per part
    assert all(p["session"].startswith("har-browse v") for p in camp["parts"])
    sent = [(e["request"]["method"], e["request"]["url"]) for x in fake_docker.parts()
            for e in json.loads(x["har"])["log"]["entries"]]
    assert ("GET", f"{BASE}/account") in sent                                  # from the capture
    assert ("POST", f"{BASE}/login") not in sent                               # the login request is never replayed
    assert not any("logout" in u or "delete" in u or "other.example.net" in u for _, u in sent)
    vdir = cfg.evidence_root / t.name / "zap-report" / f"v{item['version']:04d}"
    names = {p.name for p in vdir.rglob("*")}
    assert {"plan.yaml", "plan-discovery.yaml", "plan-part.yaml", "parts.txt", f"zap-parts-campaign-{camp['id']}.json",
            zap_report.SURFACE_FILE} <= names
    found = zap_report.load_surface(vdir)                                      # the active probes' extra input
    assert sorted({(r["method"], r["url"]) for r in found}) == sorted(set(sent))
    assert all(set(r) <= {"method", "url", "content_type", "query", "form", "body"} for r in found)
    rep = zap_report.latest_report(db, t)
    assert rep and rep["evidence_ver"] == item["version"]
    assert not zap_parts.campaign_dir(cfg, t, camp["id"]).exists()             # part files dropped when done
    for secret in (SESSION_VALUE, CSRF_VALUE, EXPORT_SECRET):
        for d in ("zap-report", "_zap-run"):                                   # (har-browse keeps its own state)
            assert secret not in _tree(cfg.evidence_root / t.name / d)
        assert secret not in "\n".join(db.connect().iterdump())
    assert not list(zap_run.runtime_dir().glob("zap-*-out"))


def test_expired_session_stops_and_the_next_run_continues(world, fake_docker, fake_session_probe):
    session_world(world)
    _parts_cfg(world)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    # checks: before the run, before discovery, before part 1, then logged out before part 2
    fake_session_probe.script = [_obs(), _obs(), _obs(), _dead()]
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "failed" and "session expired" in item["message"] and "1 of" in item["message"]
    camp = zap_parts.latest_campaign(db, t)
    assert camp["status"] == "open" and camp["done"] == 1
    assert zap_parts.campaign_dir(cfg, t, camp["id"]).exists()
    for secret in (SESSION_VALUE, EXPORT_SECRET):                              # the open campaign's files too
        assert secret not in _tree(cfg.evidence_root / t.name / "_zap-run")
    first = len(fake_docker.runs())
    assert first == 2                                                           # discovery + part 1
    job2 = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    assert run_now(runner(world), job2) == "done"
    assert rmod.job_items(db, job2)[0]["status"] == "complete"
    camp = zap_parts.campaign(db, camp["id"])
    assert camp["status"] == "done"
    assert len(fake_docker.runs()) - first == len(camp["parts"]) - 1          # no new discovery, part 1 skipped
    assert {p["job_id"] for p in camp["parts"]} == {job, job2}


def test_session_dies_while_a_part_runs(world, fake_docker, fake_session_probe):
    session_world(world)
    _parts_cfg(world, zap_session_every=1)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    fake_docker.set(parts={"work-001": "hang"})
    # before the run, before discovery, before part 1, then the watch while part 1 hangs
    fake_session_probe.script = [_obs(), _obs(), _obs(), _dead()]
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "failed" and "session expired" in item["message"] and "during part 1" in item["message"]
    camp = zap_parts.latest_campaign(db, t)
    assert camp["parts"][0]["status"] == "pending" and camp["done"] == 0


def test_failed_part_is_retried_and_restart_starts_over(world, fake_docker, fake_session_probe):
    session_world(world)
    _parts_cfg(world)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    fake_docker.set(parts={"work-002": "noreport"})
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    run_now(runner(world), job)
    item = rmod.job_items(db, job)[0]
    assert item["status"] == "failed" and "part(s) 2 failed" in item["message"]
    camp = zap_parts.latest_campaign(db, t)
    assert camp["parts"][1]["status"] == "failed" and camp["done"] == len(camp["parts"]) - 1
    job2 = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True, restart=True)
    camp2 = zap_parts.latest_campaign(db, t)
    assert camp2["id"] != camp["id"] and zap_parts.campaign(db, camp["id"])["status"] == "closed"
    fake_docker.set(parts={})
    run_now(runner(world), job2)
    assert rmod.job_items(db, job2)[0]["status"] == "complete"


def test_login_plan_runs_in_one_go_unless_asked(world, fake_docker):
    approve(world)
    _parts_cfg(world)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, user="scan", password=SECRET)
    assert db.one("SELECT zap_parts FROM jobs WHERE id = ?", (job,))["zap_parts"] == 0
    with pytest.raises(zap_run.ZapRunError, match="spider|activeScan"):   # the test template has neither
        zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, user="scan", password=SECRET, parts=True)


def test_page_shows_the_campaign(world, fake_docker, fake_session_probe):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    session_world(world)
    _parts_cfg(world)
    fake_session_probe.script = [_obs(), _obs(), _obs(), _dead()]
    job = zap_run.enqueue(world["cfg"], db, catmod.load(), world["t"], "admin", agree=True, cookie_from_capture=True)
    run_now(runner(world), job)
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin = app.test_client()
    login(admin, "admin", ADMIN_PW)
    page = admin.get("/t/www.example.com/scanners/zap").get_data(as_text=True)
    assert 'name="parts" value="1" checked' in page and 'name="restart"' in page
    assert "1 of " in page and "part(s) done" in page and "<td>/shop</td>" in page
    assert '<div class="warnbox">Job ' in page and "session expired" in page
    admin.post("/t/www.example.com/scanners/zap/run", data={"csrf": csrf_of(admin), "agree": "1",
                                                          "cookie_source": "capture", "parts": "1", "restart": "1"})
    assert zap_parts.latest_campaign(db, world["t"])["done"] == 0


def test_log_section():
    text = ("\n===== discovery =====\ncrawl\n\n===== part 1 of 2 (/a) =====\none\n"
            "===== session: logged in =====\nmore\n\n===== part 2 of 2 (/b) =====\ntwo\nexit 1\n")
    assert zap_run.log_section(text, 1) == "===== part 1 of 2 (/a) =====\none\n===== session: logged in =====\nmore\n\n"
    assert zap_run.log_section(text, 2) == "===== part 2 of 2 (/b) =====\ntwo\nexit 1\n"
    assert zap_run.log_section(text, 3) == ""


def test_web_job_log(world, fake_docker):
    db = world["db"]
    users.add(db, "guest", GUEST_PW, "guest", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    guest = app.test_client()
    login(guest, "guest", GUEST_PW)
    approve(world)
    job_id = zap_run.enqueue(world["cfg"], db, catmod.load(), world["t"], "admin", agree=True,
                             user="scan", password=SECRET)
    base = f"/t/www.example.com/scanners/zap/run/{job_id}/log"
    assert guest.get(base).status_code == 404                          # not started: no log
    log = zap_run.log_path(world["cfg"], world["t"], job_id)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("===== part 1 of 2 (/a) =====\nok\n===== part 2 of 2 (/b) =====\nboom\n")
    r = guest.get(base)
    assert r.status_code == 200 and r.mimetype == "text/plain" and "boom" in r.get_data(as_text=True)
    assert guest.get(base + "?part=2").get_data(as_text=True) == "===== part 2 of 2 (/b) =====\nboom\n"
    assert guest.get(f"/t/www.example.com/scanners/zap/run/{job_id + 99}/log").status_code == 404
    assert f"run/{job_id}/log" in guest.get("/t/www.example.com/scanners/zap").get_data(as_text=True)


def test_entries_zap_cannot_import_are_left_out(tmp_path):
    bad = _x("GET", "/shop/dead")
    bad["response"]["status"] = -1                     # no response: aborted / timed out
    h2 = _x("GET", "/shop/h2")
    h2["response"]["httpVersion"], h2["request"]["httpVersion"] = "h2", "h2"
    h2["response"]["statusText"] = "OK\r\nX"
    parts = zap_parts.plan_parts([bad, h2], [r"^https://www\.example\.com/.*"], [], size=10)
    es = [e for p in parts for e in p["entries"]]
    assert [e["request"]["url"] for e in es] == [f"{BASE}/shop/h2"]
    assert es[0]["response"]["httpVersion"] == es[0]["request"]["httpVersion"] == "HTTP/2"
    assert es[0]["response"]["statusText"] == "OKX"
    assert [zap_parts.http_version(v) for v in ("", "http/1.1", "HTTP/1.0", "h3", "spdy")] == \
        ["HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/3", "HTTP/1.1"]
    # a part file written before the fix is repaired in place before ZAP reads it
    f = tmp_path / "part-005.har"
    old = zap_parts.slim(h2)
    old["response"]["httpVersion"] = "h2"
    f.write_text(zap_parts.har_doc([zap_parts.slim(bad), old]))
    assert zap_parts.repair_part_file(f) == (1, 1)
    doc = json.loads(f.read_text())["log"]["entries"]
    assert len(doc) == 1 and doc[0]["response"]["httpVersion"] == "HTTP/2"
    before = f.read_text()
    assert zap_parts.repair_part_file(f) == (1, 0) and f.read_text() == before


def test_part_file_of_an_open_campaign_is_repaired_before_the_retry(world, fake_docker, fake_session_probe):
    session_world(world)
    _parts_cfg(world)
    cfg, db, t = world["cfg"], world["db"], world["t"]
    fake_docker.set(parts={"work-002": "noreport"})
    job = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    run_now(runner(world), job)
    camp = zap_parts.latest_campaign(db, t)
    f = zap_parts.part_file(cfg, t, camp["id"], 2)
    doc = json.loads(f.read_text())
    dead = json.loads(json.dumps(doc["log"]["entries"][0]))
    dead["request"]["url"], dead["response"]["status"] = f"{BASE}/dead", -1   # as a pre-fix part file held it
    doc["log"]["entries"].append(dead)
    f.write_text(json.dumps(doc))
    fake_docker.set(parts={})
    job2 = zap_run.enqueue(cfg, db, catmod.load(), t, "admin", agree=True, cookie_from_capture=True)
    run_now(runner(world), job2)
    assert rmod.job_items(db, job2)[0]["status"] == "complete"
    sent = [e["request"]["url"] for e in json.loads(fake_docker.parts()[-1]["har"])["log"]["entries"]]
    assert sent and f"{BASE}/dead" not in sent
    assert "1 request(s) with no response left out" in zap_run.log_path(cfg, t, job2).read_text()
