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
from wstg import zap_report, zap_run, zapgen
from wstg.web import create_app

SECRET = "Pa55-w0rd-for-scan"

FAKE = r'''#!PYTHON
import json, os, pathlib, sys, time
here = pathlib.Path(__file__).resolve().parent
conf = json.loads((here / "fake.json").read_text())
args = sys.argv[1:]
with open(here / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": args, "user": os.environ.get("ZAP_USER"), "password": os.environ.get("ZAP_PASS")}) + "\n")
if args[0] == "image":
    sys.exit(0 if conf.get("image", True) else 1)
if args[0] in ("stop", "kill"):
    (here / "stopped").write_text(args[0])
    sys.exit(0)
if args[0] == "run":
    work = pathlib.Path(args[args.index("-v") + 1].split(":")[0])
    print("ZAP starting; user", os.environ.get("ZAP_USER"), "password", os.environ.get("ZAP_PASS"), flush=True)
    assert (work / "plan.yaml").is_file()
    mode = conf.get("mode", "ok")
    if mode == "ok":
        (work / "reports" / "zap-full.json").write_bytes(pathlib.Path(conf["report"]).read_bytes())
        (work / "reports" / "zap-full.html").write_text("<html>report</html>")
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
sys.exit(2)
'''


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    bin_ = tmp_path / "fakebin"
    bin_.mkdir()
    exe = bin_ / "docker"
    exe.write_text(FAKE.replace("PYTHON", sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    rep = tmp_path / "report.json"
    rep.write_bytes(report_json())
    (bin_ / "fake.json").write_text(json.dumps({"mode": "ok", "report": str(rep)}))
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
                              with_credentials=True)
    s = " ".join(argv)
    assert argv[:4] == ["docker", "run", "--rm", "--name"] and "wstg-zap-7" in argv
    assert "--memory 4g --memory-swap 4g" in s
    assert "-e ZAP_USER -e ZAP_PASS" in s and "ZAP_PASS=" not in s
    assert "--add-host www.example.com:203.0.113.10" in s
    assert "--add-host host.docker.internal:host-gateway" in s
    assert "network.connection.httpProxy.host=host.docker.internal" in s
    assert "network.connection.httpProxy.port=8080" in s
    assert argv[argv.index("zap.sh") - 1] == cfg.zap_image
    assert argv[argv.index("zap.sh"):argv.index("zap.sh") + 4] == ["zap.sh", "-cmd", "-autorun", "/zap/wrk/plan.yaml"]
    assert zap_run._heap("4g") == "-Xmx3072m"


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
    base = "/t/www.example.com/tools/zap"
    page = admin.get(base).get_data(as_text=True)
    assert "5. Run ZAP" in page and 'name="zap_pass"' in page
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
