"""Nuclei: plan (nuclei.py, scanplan.py), run in docker (nuclei_run.py) with a fake `docker` on PATH,
results -> WSTG links, the Scanners > Nuclei page. Nothing is started or contacted."""

import dataclasses
import json
import os
import stat
import sys
from datetime import date, timedelta

import pytest
import yaml

from conftest import ADMIN_PW, GUEST_PW, csrf_of, login
from wstg import catalog as catmod
from wstg import config as cfgmod
from wstg import evidence as evmod
from wstg import nuclei, nuclei_run, scanplan, users
from wstg import runner as rmod
from wstg import tags as tagmod
from wstg import targets as tm
from wstg.web import create_app

BASE = "https://www.example.com"

FAKE = r'''#!PYTHON
import json, os, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
conf = json.loads((here / "fake.json").read_text())
args = sys.argv[1:]
with open(here / "calls.jsonl", "a") as f:
    f.write(json.dumps({"argv": args}) + "\n")
if args[0] == "image":
    sys.exit(0 if conf.get("image", True) else 1)
if args[0] in ("stop", "kill", "rm"):
    sys.exit(0)
if args[0] == "inspect":
    print("true" if conf.get("mode") == "oom" else "false")
    sys.exit(0)
if args[0] == "run":
    vols = [args[i + 1] for i, a in enumerate(args) if a == "-v"]
    work = pathlib.Path([v for v in vols if ":/work:" in v][0].split(":")[0])
    assert (work / "plan.yaml").is_file()
    print("[INF] Templates loaded for current scan: 42", flush=True)
    print(conf.get("log", ""), flush=True)
    if conf.get("elog"):
        (work / "errors.jsonl").write_text(conf["elog"])
    mode = conf.get("mode", "ok")
    if mode == "ok":
        (work / "results.jsonl").write_text(conf["results"])
        sys.exit(0)
    if mode == "none":
        sys.exit(0)
    if mode == "oom":
        sys.exit(137)
    sys.exit(1)
sys.exit(2)
'''


def hit(tid, tags, sev="medium", url=f"{BASE}/x", matcher=""):
    return json.dumps({"template-id": tid, "info": {"name": tid.title(), "severity": sev, "tags": tags},
                       "matched-at": url, "matcher-name": matcher, "extracted-results": ["v1"]})


RESULTS = "\n".join([hit("git-config", "config,exposure,git", url=f"{BASE}/.git/config"),
                     hit("http-missing-security-headers", "misconfig,headers", sev="info",
                         matcher="strict-transport-security"),
                     hit("weird-thing", ["nothing-known"], sev="low")]) + "\n"


@pytest.fixture
def world(cfg, db, tmp_path):
    tdir = tmp_path / "nuclei-templates"
    for d in ("http/cves", "http/osint", "ssl"):
        (tdir / d).mkdir(parents=True)
    (tdir / "http/cves/x.yaml").write_text("id: x\n")
    cfg = dataclasses.replace(cfg, nuclei_templates=str(tdir))
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443", base_url=BASE,
                    authorization_ref="TEST-1", valid_from=(date.today() - timedelta(days=1)).isoformat(),
                    valid_until=(date.today() + timedelta(days=30)).isoformat(), actor="test")
    return {"cfg": cfg, "db": db, "t": t, "store": evmod.Store(cfg, db), "tdir": tdir}


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    bin_ = tmp_path / "fakebin"
    bin_.mkdir()
    exe = bin_ / "docker"
    exe.write_text(FAKE.replace("PYTHON", sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    (bin_ / "fake.json").write_text(json.dumps({"mode": "ok", "results": RESULTS}))
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    run_dir = tmp_path / "xdg"
    run_dir.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run_dir))

    class Fake:
        def set(self, **kw):
            conf = json.loads((bin_ / "fake.json").read_text())
            conf.update(kw)
            (bin_ / "fake.json").write_text(json.dumps(conf))

        def runs(self):
            p = bin_ / "calls.jsonl"
            calls = [json.loads(x)["argv"] for x in p.read_text().splitlines()] if p.exists() else []
            return [c for c in calls if c[0] == "run"]
    return Fake()


def approve(world, **kw):
    p = nuclei.generate(world["cfg"], world["db"], world["t"], "admin", **kw)
    scanplan.approve(world["db"], world["t"], nuclei.SCANNER, p["id"], p["sha256"], "admin")
    return p


def runner(world):
    return rmod.Runner(world["cfg"], world["db"], catmod.load(), world["store"])


def run_now(r, job):
    assert r.claim(job) == job
    return r.run_job(job)


# ---- config ------------------------------------------------------------------------------

def test_config_defaults_and_pinned_image(cfg):
    assert cfg.nuclei_image == cfgmod.DEFAULT_NUCLEI_IMAGE and cfg.nuclei_timeout == 7200
    assert cfg.nuclei_templates_dir() == cfg.evidence_root.parent / "nuclei-templates"
    assert cfgmod.pinned_image("projectdiscovery/nuclei:v3.11.1")
    for bad in ("projectdiscovery/nuclei", "projectdiscovery/nuclei:latest", "projectdiscovery/nuclei:v3"):
        assert not cfgmod.pinned_image(bad)


# ---- plan --------------------------------------------------------------------------------

def test_plan_targets_scope_only_and_is_fenced(world):
    p = nuclei.generate(world["cfg"], world["db"], world["t"], "admin")
    doc = yaml.safe_load(p["text"])
    assert doc["target"] == [f"{BASE}/"]
    assert doc["templates"] == ["/templates/http/", "/templates/ssl/"]
    assert doc["exclude-templates"] == ["/templates/http/osint/"]            # only folders that exist
    assert {"dos", "intrusive", "osint", "default-login", "fuzz"} <= set(doc["exclude-tags"])
    assert doc["severity"] == ["low", "medium", "high", "critical"]
    assert doc["no-interactsh"] is True and doc["follow-host-redirects"] is True and doc["rate-limit"] == 20
    assert p["status"] == "proposed" and p["sha256"] == scanplan.sha(p["text"])
    with pytest.raises(nuclei.NucleiError, match="no approved Nuclei plan"):
        nuclei.approved(world["db"], world["t"])


@pytest.mark.parametrize("change,words", [
    (lambda d: d.update({"proxy": ["http://198.51.100.1:8080"]}), "keys the tool does not allow: proxy"),
    (lambda d: d.update({"target": ["https://other.example.net/"]}), "changes the targets"),
    (lambda d: d.update({"no-interactsh": False}), "no-interactsh: true"),
    (lambda d: d.update({"templates": ["/etc/"]}), "inside /templates/"),
    (lambda d: d.update({"templates": ["/templates/../etc/"]}), "inside /templates/"),
])
def test_fence_refuses_what_the_tool_does_not_allow(world, change, words):
    p = nuclei.generate(world["cfg"], world["db"], world["t"], "admin")
    doc = yaml.safe_load(p["text"])
    change(doc)
    with pytest.raises(nuclei.NucleiError, match=words):
        nuclei.check_text(yaml.safe_dump(doc), [f"{BASE}/"])


def test_options_and_their_limits(world):
    p = nuclei.generate(world["cfg"], world["db"], world["t"], "admin", severities=["info", "high"], rate_limit=5)
    doc = yaml.safe_load(p["text"])
    assert doc["severity"] == ["info", "high"] and doc["rate-limit"] == 5
    assert any("info" in w for w in p["plan"]["draft"]["warnings"])
    with pytest.raises(nuclei.NucleiError, match="at least one severity"):
        nuclei.generate(world["cfg"], world["db"], world["t"], "admin", severities=["bogus"])
    with pytest.raises(nuclei.NucleiError, match="rate limit"):
        nuclei.generate(world["cfg"], world["db"], world["t"], "admin", rate_limit=500)


def test_missing_templates_folder_is_said(world, tmp_path):
    cfg = dataclasses.replace(world["cfg"], nuclei_templates=str(tmp_path / "nope"))
    with pytest.raises(nuclei.NucleiError, match="does not exist"):
        nuclei.generate(cfg, world["db"], world["t"], "admin")


def test_approval_needs_the_current_proposal_and_its_hash(world):
    db, t = world["db"], world["t"]
    p1 = nuclei.generate(world["cfg"], db, t, "admin")
    p2 = nuclei.generate(world["cfg"], db, t, "admin", rate_limit=7)
    with pytest.raises(scanplan.PlanError, match="no longer the current one"):
        scanplan.approve(db, t, nuclei.SCANNER, p1["id"], p1["sha256"], "admin")
    with pytest.raises(scanplan.PlanError, match="changed since it was shown"):
        scanplan.approve(db, t, nuclei.SCANNER, p2["id"], "0" * 64, "admin")
    scanplan.approve(db, t, nuclei.SCANNER, p2["id"], p2["sha256"], "admin")
    assert nuclei.approved(db, t)["id"] == p2["id"]
    with db.tx() as conn:                                             # tampered after approval
        conn.execute("UPDATE scanner_plans SET text = text || '# x' WHERE id = ?", (p2["id"],))
    with pytest.raises(nuclei.NucleiError, match="does not match its recorded hash"):
        nuclei.approved(db, t)


def test_plans_are_per_tag(world):
    db, t = world["db"], world["t"]
    approve(world)
    tagmod.create(db, t, "cf-on", "test")
    world["store"].select_tag(t, "cf-on", "test")
    with pytest.raises(nuclei.NucleiError, match="no approved"):
        nuclei.approved(db, t)


# ---- results -----------------------------------------------------------------------------

def test_wstg_map_names_known_tests_only():
    assert nuclei.check_map(nuclei.load_map(), set(catmod.load().tests)) == []


def test_parse_link_and_index(world):
    rep = nuclei.import_report(world["db"], world["store"], catmod.load(), world["t"], RESULTS.encode(),
                               "nuclei.jsonl", "admin")
    assert rep["hits"] == 3 and rep["evidence_ver"] == 1
    hits = {h["rule_id"]: h for h in nuclei.hits(world["db"], rep["id"])}
    assert hits["git-config"]["wstg"] == ["WSTG-CONF-02", "WSTG-CONF-04"]
    assert "WSTG-CONF-07" in hits["http-missing-security-headers"]["wstg"]       # by matcher name
    assert hits["weird-thing"]["wstg"] == []
    by = nuclei.by_test(world["db"], world["t"])
    assert by["WSTG-CONF-04"] == {"hits": 1, "open": 1, "false_positive": 0}
    nuclei.set_verdict(world["db"], world["t"], hits["git-config"]["id"], "false-positive", "admin")
    assert nuclei.by_test(world["db"], world["t"])["WSTG-CONF-04"]["false_positive"] == 1
    with pytest.raises(nuclei.NucleiError, match="verdict must be"):
        nuclei.set_verdict(world["db"], world["t"], hits["git-config"]["id"], "pass", "admin")


def test_parse_refuses_what_is_not_nuclei_output():
    with pytest.raises(nuclei.NucleiError):
        nuclei.parse(b'{"foo": 1}\n')
    with pytest.raises(nuclei.NucleiError):
        nuclei.parse(b"hello world\n")
    r = nuclei.parse(RESULTS.encode() + b"garbage\n")
    assert len(r["hits"]) == 3 and r["bad_lines"] == 1


# ---- run ---------------------------------------------------------------------------------

def test_argv_forces_the_safety_flags(world):
    cfg = dataclasses.replace(world["cfg"], http_proxy="http://127.0.0.1:8080")
    argv = nuclei_run.build_argv(cfg, 9, world["tdir"].parent / "w", ("www.example.com", "203.0.113.10"))
    s = " ".join(argv)
    assert argv[:4] == ["docker", "run", "--name", "wstg-nuclei-9"] and "--rm" not in argv
    assert f"-v {world['tdir']}:/templates:ro" in s and "--memory 2g --memory-swap 2g" in s
    assert "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true" in s
    i = argv.index(cfg.nuclei_image)
    assert argv[i + 1:i + 3] == ["-config", "/work/plan.yaml"]
    for flag in ("-duc", "-ni", "-nc", "-jle"):
        assert flag in argv[i:]
    assert "-proxy http://host.docker.internal:8080" in s and "--add-host www.example.com:203.0.113.10" in s


def test_run_stores_and_links_the_hits(world, fake_docker):
    approve(world)
    with pytest.raises(nuclei_run.NucleiRunError, match="owner agreed"):
        nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=False)
    job = nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    assert run_now(runner(world), job) == "done"
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "complete" and "3 hit(s)" in item["message"]
    v = world["store"].load(world["t"].name, "nuclei-report")
    assert v and v.meta["templates"]["files"] == 1 and v.meta["plan_sha256"]
    assert {i.file for i in v.items} >= {"nuclei.log", "plan.yaml", "results.jsonl"}
    rep = nuclei.latest_report(world["db"], world["t"])
    assert rep["job_id"] == job and rep["hits"] == 3
    assert fake_docker.runs()[0][-1] != "-proxy"


def test_run_without_hits_is_complete(world, fake_docker):
    approve(world)
    fake_docker.set(mode="none")
    job = nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "complete" and "0 hit(s)" in item["message"]


NUCLEI_LOG = """[\x1b[33mWRN\x1b[0m] Found 1 templates loaded with deprecated protocol syntax
[WRN] Found 258 templates with runtime error (use -validate flag for further examination)
[0:01:00] | Templates: 42 | Hosts: 1 | RPS: 7 | Matched: 0 | Errors: 2 | Requests: 431/1200 (35%)
[0:02:00] | Templates: 42 | Hosts: 1 | RPS: 4 | Matched: 0 | Errors: 3 | Requests: 1210/1200 (100%)
[INF] Scan completed in 2m. 0 matches found."""


def test_run_without_hits_says_what_was_not_tested(world, fake_docker):
    approve(world)
    elog = "\n".join([json.dumps({"template": "a", "input": f"{BASE}/a", "error": "context deadline exceeded"}),
                       json.dumps({"template": "a", "input": f"{BASE}/b",
                                   "error": "read tcp 192.0.2.1:443: i/o timeout"}),
                       json.dumps({"template": "b", "input": f"{BASE}/", "error": "connection reset by peer"})])
    fake_docker.set(mode="none", log=NUCLEI_LOG, elog=elog)
    job = nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    assert "-elog" in nuclei_run.build_argv(world["cfg"], job, world["tdir"], ("", ""))
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "complete" and "0 hit(s)" in item["message"]
    assert "3 of 1210 requests ended in an error (0.2%); mostly timeout" in item["message"]
    assert "258 templates did not run" in item["message"]
    v = world["store"].load(world["t"].name, "nuclei-report")
    assert v.meta["summary"] == "Nuclei run (0 hits; 3 request errors; 258 templates not run)"
    assert v.meta["run_stats"]["completed"] and v.meta["run_stats"]["planned"] == 1200
    caps = {i.file: i.caption for i in v.items}
    assert caps["errors.jsonl"].startswith("Nuclei error log")
    text = (v.path / "errors-summary.txt").read_text()
    assert "     2  timeout" in text and "     1  connection reset / closed" in text
    assert "192.0.2.1" not in text and "read tcp N.N.N.N:N: i/o timeout" not in text
    rep = nuclei.latest_report(world["db"], world["t"])
    assert any("not a pass" in w for w in rep["warnings"])


def test_log_stats_of_a_run_that_stopped():
    st = nuclei.log_stats("[0:01:00] | Templates: 9 | Hosts: 1 | RPS: 7 | Matched: 1 | Errors: 0 | Requests: 5/90 (5%)")
    assert st["matched"] == 1 and not st["completed"]
    assert nuclei.run_warnings(st, None) == [
        "the log has no 'Scan completed' line: the scan may have stopped before the end"]
    assert nuclei.run_warnings(nuclei.log_stats(""), None) == []


def test_out_of_memory_and_changed_plan(world, fake_docker):
    approve(world)
    fake_docker.set(mode="oom")
    job = nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "failed" and "WSTG_NUCLEI_MEMORY" in item["message"]
    assert nuclei.latest_report(world["db"], world["t"]) is None
    fake_docker.set(mode="ok")
    job = nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)
    approve(world, rate_limit=3)                       # another plan approved while the job waited
    run_now(runner(world), job)
    item = rmod.job_items(world["db"], job)[0]
    assert item["status"] == "refused" and "changed since the run was queued" in item["message"]
    assert len(fake_docker.runs()) == 1


def test_missing_image_refuses_the_queue(world, fake_docker):
    approve(world)
    fake_docker.set(image=False)
    with pytest.raises(nuclei_run.NucleiRunError, match="not pulled"):
        nuclei_run.enqueue(world["cfg"], world["db"], catmod.load(), world["t"], "admin", agree=True)


# ---- web ---------------------------------------------------------------------------------

def test_web_flow(world, fake_docker):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    users.add(db, "guest", GUEST_PW, "guest", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin, guest = app.test_client(), app.test_client()
    login(admin, "admin", ADMIN_PW)
    login(guest, "guest", GUEST_PW)
    base = "/t/www.example.com/scanners/nuclei"
    assert 'href="/t/www.example.com/scanners/nuclei"' in admin.get("/t/www.example.com/scanners").get_data(as_text=True)
    page = admin.get(base).get_data(as_text=True)
    assert "1. Plan" in page and "Generate a proposal" in page
    assert guest.post(base + "/generate", data={"csrf": csrf_of(guest)}).status_code == 403
    tok = csrf_of(admin)
    admin.post(base + "/generate", data={"csrf": tok, "severity": ["high", "critical"], "rate_limit": "10"})
    prop = scanplan.current(db, world["t"], nuclei.SCANNER, "proposed")
    assert prop and yaml.safe_load(prop["text"])["severity"] == ["high", "critical"]
    assert "Approve this proposal" in admin.get(base).get_data(as_text=True)
    admin.post(base + "/approve", data={"csrf": tok, "plan": prop["id"], "sha256": prop["sha256"]})
    assert nuclei.approved(db, world["t"])["id"] == prop["id"]
    r = guest.get(base + "/approved.yaml")
    assert r.status_code == 200 and b"no-interactsh: true" in r.data
    admin.post(base + "/run", data={"csrf": tok})
    assert nuclei_run.active(db, world["t"]) is None                      # no agreement: not queued
    admin.post(base + "/run", data={"csrf": tok, "agree": "1"})
    job = nuclei_run.active(db, world["t"])
    assert job and job["status"] == "queued" and job["scan_plan"] == prop["id"]
    run_now(runner(world), job["id"])
    page = admin.get(base).get_data(as_text=True)
    assert "git-config" in page and "WSTG-CONF-04" in page and "not linked" in page
    h = next(x for x in nuclei.hits(db, nuclei.latest_report(db, world["t"])["id"]) if x["rule_id"] == "git-config")
    assert guest.post(f"{base}/hit/{h['id']}", data={"csrf": csrf_of(guest), "verdict": "confirmed"}).status_code == 403
    admin.post(f"{base}/hit/{h['id']}", data={"csrf": tok, "verdict": "confirmed"})
    wp = admin.get("/t/www.example.com/wstg/WSTG-CONF-04").get_data(as_text=True)
    assert 'id="nuclei"' in wp and "git-config" in wp and "confirmed" in wp
    idx = admin.get("/t/www.example.com/").get_data(as_text=True)
    assert "Nuclei 1/1" in idx


def test_web_import(world):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    c = app.test_client()
    login(c, "admin", ADMIN_PW)
    import io
    c.post("/t/www.example.com/scanners/nuclei/import",
           data={"csrf": csrf_of(c), "results": (io.BytesIO(RESULTS.encode()), "n.jsonl")},
           content_type="multipart/form-data")
    assert nuclei.latest_report(db, world["t"])["hits"] == 3
