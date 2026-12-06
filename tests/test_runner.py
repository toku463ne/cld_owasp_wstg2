"""Runner tests: a synthetic catalog with harmless local commands only."""

import os
import socket
import subprocess
import sys
import time

import pytest

from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import runner as rmod
from wstg import targets as tm

PY = sys.executable


def ev(eid, argv, level="light", passive=True, **kw):
    return catmod.Evidence(id=eid, title=eid, target_type="fqdn", kind="auto", level=level, passive=passive,
                           argv=tuple(argv), **kw)


@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443", base_url="https://www.example.com",
                    authorization_ref="Contract 2026-001", valid_from="2000-01-01", valid_until="2099-12-31",
                    actor="test")
    return t


def make(cfg, db, *evs):
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in evs})
    store = evmod.Store(cfg, db)
    return rmod.Runner(cfg, db, cat, store), store


def run(r, t, mode="light"):
    job = rmod.enqueue(r.db, r.cat, t, mode, "test")
    assert r.claim() == job
    r.run_job(job)
    return {i["evidence_id"]: i for i in rmod.job_items(r.db, job)}


def test_plan_orders_shortest_expected_first(cfg, db):
    # est when set; otherwise heavy = slow, light = quick. Inputs still win over est.
    evs = [
        ev("slow", ["true"], level="full", heavy=True, est=36000, load_note="n"),
        ev("quick", ["true"], est=10),
        ev("mid", ["true"], est=600),
        ev("heavy-no-est", ["true"], level="full", heavy=True, load_note="n"),  # default 1800
        ev("needs-mid", ["true"], est=5, inputs=("mid",)),                      # est small but depends on mid
    ]
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in evs})
    target = tm.Target(id=1, name="www.example.com", type="fqdn", parent_id=None,
                       parent_name=None, description="", created_at="")
    order = [e.id for e in rmod.plan(cat, target, "full")]
    # needs-mid has the smallest est but is pulled after mid (its input); mid comes
    # with it, ahead of quick. Otherwise shortest-first, heavy/slow last.
    assert order == ["mid", "needs-mid", "quick", "heavy-no-est", "slow"]


def test_light_mode_collects_and_resumes(cfg, db, site):
    r, store = make(cfg, db,
                    ev("hello", [PY, "-c", "import sys; print('host {fqdn}'); open(sys.argv[1], 'w').write('x')",
                                 "{out}/extra.txt"], files=("extra.txt",)),
                    ev("slow", [PY, "-c", "print(1)"], level="full"))
    items = run(r, site)
    assert list(items) == ["hello"] and items["hello"]["status"] == "complete"
    v = store.load(site.name, "hello")
    assert (v.path / "stdout.txt").read_text() == "host www.example.com\n"
    assert {i.file for i in v.items} == {"stdout.txt", "extra.txt"}
    assert v.meta["argv"][0] == PY and v.meta["exit_code"] == 0
    # second run in full mode: hello is skipped, slow runs
    items = run(r, site, "full")
    assert items["hello"]["status"] == "skipped" and items["slow"]["status"] == "complete"
    assert [h["version"] for h in store.history(site, "hello")] == [1]


@pytest.mark.slow
def test_failures_are_never_complete(cfg, db, site):
    r, store = make(cfg, db,
                    ev("exit3", [PY, "-c", "import sys; print('partial'); sys.exit(3)"]),
                    ev("nofile", [PY, "-c", "print(1)"], files=("expected.json",)),
                    ev("ok8", [PY, "-c", "import sys; sys.exit(8)"], ok_exit_codes=(0, 8)),
                    ev("slowpoke", [PY, "-c", "import time; time.sleep(30)"], timeout=1),
                    ev("notool", ["wstg-no-such-tool-xyz", "{fqdn}"]))
    items = run(r, site)
    assert items["exit3"]["status"] == "failed" and items["exit3"]["message"] == "exit code 3"
    assert items["nofile"]["message"] == "missing output: expected.json"
    assert items["ok8"]["status"] == "complete"
    assert "timed out" in items["slowpoke"]["message"]
    assert "tool not installed" in items["notool"]["message"]
    for eid in ("exit3", "nofile", "slowpoke"):
        assert store.load(site.name, eid) is None                       # no latest
        assert store.history(site, eid)[0]["status"] == "failed"        # but kept for review
    # a failed collection is tried again next time
    items = run(r, site)
    assert items["exit3"]["status"] == "failed" and items["ok8"]["status"] == "skipped"


def test_scope_is_checked_before_running(cfg, db, site, tmp_path):
    marker = tmp_path / "ran"
    r, store = make(cfg, db,
                    ev("outside", ["touch", str(marker), "https://evil.example.org/"], passive=False),
                    ev("inside", [PY, "-c", "print('ok')", "{base_url}/"], passive=False),
                    ev("badport", [PY, "-c", "print('ok')", "https://www.example.com:8080/"], passive=False))
    items = run(r, site)
    assert items["outside"]["status"] == "refused" and "not in the scope" in items["outside"]["message"]
    assert items["badport"]["status"] == "refused" and "port 8080" in items["badport"]["message"]
    assert items["inside"]["status"] == "complete"
    assert not marker.exists()
    assert store.history(site, "outside") == []

    # queueing needs a valid scope record
    r2, _ = make(cfg, db, ev("again", [PY, "-c", "print(1)"]))
    job = rmod.enqueue(db, r2.cat, site, "light", "test")
    # ... and it is checked again right before each command (it may expire meanwhile)
    tm.update_scope(db, site, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="", valid_from="", valid_until="",
                    actor="test")
    assert r2.claim() == job
    r2.run_job(job)
    items = {i["evidence_id"]: i for i in rmod.job_items(db, job)}
    assert items["again"]["status"] == "refused" and "no authorization" in items["again"]["message"]
    with pytest.raises(rmod.RunError, match="set the scope record"):
        rmod.enqueue(db, r2.cat, site, "light", "test")


def test_only_one_active_job_and_cancel(cfg, db, site):
    r, store = make(cfg, db, ev("a", [PY, "-c", "print(1)"]), ev("b", [PY, "-c", "print(2)"]))
    job = rmod.enqueue(db, r.cat, site, "light", "test")
    with pytest.raises(rmod.RunError, match="still active"):
        rmod.enqueue(db, r.cat, site, "light", "test")
    rmod.cancel(db, job, "test")
    assert rmod.last_job(db, site)["status"] == "cancelled"
    assert r.claim() is None
    # cancelling a running job stops before the next item
    job = rmod.enqueue(db, r.cat, site, "light", "test")
    assert r.claim() == job
    rmod.cancel(db, job, "test")
    assert r.run_job(job) == "cancelled"
    assert {i["status"] for i in rmod.job_items(db, job)} == {"cancelled"}


def test_recover_marks_interrupted_and_cleans_temp(cfg, db, site):
    r, store = make(cfg, db, ev("a", [PY, "-c", "print(1)"]))
    job = rmod.enqueue(db, r.cat, site, "light", "test")
    r.claim()
    tmp = store.begin(site, "a")
    (tmp / "stdout.txt").write_text("partial")
    young = store.begin(site, "a")          # e.g. a manual edit being saved right now
    dead = subprocess.Popen([PY, "-c", "pass"])
    dead.wait()
    gone = tmp.with_name(f".tmp-{dead.pid}-abc123")
    tmp.rename(gone)                         # written by a process that has ended
    tmp = gone
    os.utime(tmp, (0, 0))
    live = store.begin(site, "a")            # a capture still storing a big HAR (its writer lives)
    os.utime(live, (time.time() - 600, time.time() - 600))
    old_name = tmp.with_name(".tmp-0123456789ab")
    old_name.mkdir()
    os.utime(old_name, (0, 0))
    assert r.recover() == [job]
    assert young.exists() and live.exists() and not old_name.exists()
    assert rmod.last_job(db, site)["status"] == "interrupted"
    assert not tmp.exists() and store.load(site.name, "a") is None


def test_proxy_and_clean_environment(cfg, db, site, monkeypatch):
    monkeypatch.setenv("https_proxy", "http://198.51.100.1:3128")
    monkeypatch.setenv("SECRET_TOKEN", "do-not-leak")
    r, store = make(cfg, db, ev("env", [PY, "-c", "import os; print(sorted(os.environ))"]))
    run(r, site)
    out = (store.load(site.name, "env").path / "stdout.txt").read_text()
    assert "SECRET_TOKEN" not in out and "https_proxy" not in out
    object.__setattr__(cfg, "http_proxy", "http://127.0.0.1:8080")
    r2, store2 = make(cfg, db, ev("env2", [PY, "-c", "import os; print(os.environ['https_proxy'])"]))
    run(r2, site)
    assert (store2.load(site.name, "env2").path / "stdout.txt").read_text() == "http://127.0.0.1:8080\n"


def test_proxy_args_only_with_a_proxy_and_masked(cfg, db, site):
    argv = [PY, "-c", "import sys; print(sys.argv[1:])", "{proxy_args}", "{base_url}/"]
    e = ev("px", argv, proxy_args=("--proxy", "{proxy_hostport}", "{proxy_url}"))
    r, store = make(cfg, db, e)
    run(r, site)
    v = store.load(site.name, "px")
    assert (v.path / "stdout.txt").read_text() == "['https://www.example.com/']\n"
    assert "{proxy_args}" not in v.meta["argv"]
    # With a proxy (credentials in the URL): the proxy host is not a scope violation,
    # the tool gets the arguments, and the record masks the credentials.
    object.__setattr__(cfg, "http_proxy", "http://user:pw@proxy.example.net:3128")
    r2, store2 = make(cfg, db, ev("px2", argv, proxy_args=e.proxy_args))
    items = run(r2, site)
    assert items["px2"]["status"] == "complete", items["px2"]["message"]
    v = store2.load(site.name, "px2")
    assert (v.path / "stdout.txt").read_text() == (
        "['--proxy', 'proxy.example.net:3128', 'http://user:pw@proxy.example.net:3128', 'https://www.example.com/']\n")
    assert "pw" not in " ".join(v.meta["argv"]) and "pw" not in (v.path / "command.txt").read_text()
    assert "http://***@proxy.example.net:3128" in v.meta["argv"]


def test_direct_tool_failure_mentions_the_proxy(cfg, db, site):
    object.__setattr__(cfg, "http_proxy", "http://127.0.0.1:8080")
    r, store = make(cfg, db, ev("raw", [PY, "-c", "raise SystemExit(1)"], direct=True))
    items = run(r, site)
    assert items["raw"]["status"] == "failed" and "cannot use WSTG_HTTP_PROXY" in items["raw"]["message"]
    assert rmod.last_attempt(db, site, "raw")["status"] == "failed"


def test_missing_tool_is_reported_on_the_evidence_page_data(cfg, db, site):
    r, store = make(cfg, db, ev("nope", ["wstg-no-such-tool-xyz"]))
    items = run(r, site)
    assert items["nope"]["message"] == "tool not installed: wstg-no-such-tool-xyz"
    assert store.load(site.name, "nope") is None
    assert rmod.last_attempt(db, site, "nope")["message"].startswith("tool not installed")


@pytest.fixture
def fake_ssh(tmp_path, monkeypatch):
    """An `ssh` that runs the remote script locally (records the destination)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "ssh.log"
    (bin_dir / "ssh").write_text(
        "#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do last=$1; shift; done; shift\n"
        f"echo \"$last\" >> {log}\nexec sh -c \"$1\"\n")
    (bin_dir / "ssh").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    return log


def test_direct_tools_run_on_the_jump_host(cfg, db, site, fake_ssh):
    object.__setattr__(cfg, "http_proxy", "http://127.0.0.1:8080")
    object.__setattr__(cfg, "direct_ssh", "tester@jump.example.net")
    code = ("import os, sys; open(sys.argv[1], 'w').write(os.getcwd());"
            " print('proxy' in ' '.join(os.environ.get(k, '') for k in os.environ if 'proxy' in k))")
    r, store = make(cfg, db,
                    ev("raw", [PY, "-c", code, "{out}/r.txt"], direct=True, files=("r.txt",)),
                    ev("local", [PY, "-c", "print(1)"]),
                    ev("gone", ["wstg-no-such-tool-xyz"], direct=True))
    items = run(r, site)
    assert items["raw"]["status"] == "complete", items["raw"]["message"]
    v = store.load(site.name, "raw")
    remote_dir = (v.path / "r.txt").read_text()
    assert remote_dir.startswith("/tmp/wstg2.") and not os.path.exists(remote_dir)   # cleaned up
    assert v.meta["via"] == "tester@jump.example.net"
    assert (v.path / "command.txt").read_text().startswith("[on tester@jump.example.net] ")
    assert items["local"]["status"] == "complete" and store.load(site.name, "local").meta["via"] == ""
    assert items["gone"]["message"] == "tool not installed on tester@jump.example.net: wstg-no-such-tool-xyz"
    assert store.load(site.name, "gone") is None
    assert "tester@jump.example.net" in fake_ssh.read_text()


@pytest.mark.slow
def test_jump_host_timeout_stops_the_remote_command(cfg, db, site, fake_ssh):
    object.__setattr__(cfg, "direct_ssh", "jump")
    r, store = make(cfg, db, ev("slow", [PY, "-c", "import time; time.sleep(30)"], direct=True, timeout=2))
    t0 = __import__("time").monotonic()
    items = run(r, site)
    assert items["slow"]["status"] == "failed" and "timed out" in items["slow"]["message"]
    assert __import__("time").monotonic() - t0 < 20


def test_direct_ssh_setting_is_validated(tmp_path):
    from wstg import config
    base = {"WSTG_EVIDENCE_ROOT": str(tmp_path / "e"), "WSTG_DB_PATH": str(tmp_path / "d.db")}
    assert config.load({**base, "WSTG_DIRECT_SSH": "tester@jump.example.net"}, check_repo=False).direct_ssh
    with pytest.raises(config.ConfigError):
        config.load({**base, "WSTG_DIRECT_SSH": "-oProxyCommand=x"}, check_repo=False)


def test_pause_args_only_with_wstg_pause(cfg, db, site):
    argv = [PY, "-c", "import sys; print(sys.argv[1:])", "{pause_args}", "{base_url}/"]
    e = ev("slowly", argv, pause_args=("-p", "{pause}", "-t", "1"))
    r, store = make(cfg, db, e)
    run(r, site)
    assert (store.load(site.name, "slowly").path / "stdout.txt").read_text() == "['https://www.example.com/']\n"
    object.__setattr__(cfg, "pause", 2)
    r2, store2 = make(cfg, db, ev("slowly2", argv, pause_args=e.pause_args))
    run(r2, site)
    v = store2.load(site.name, "slowly2")
    assert (v.path / "stdout.txt").read_text() == "['-p', '2', '-t', '1', 'https://www.example.com/']\n"
    assert v.meta["pause"] == 2


def test_stopped_early_is_never_complete(cfg, db, site):
    r, store = make(cfg, db, ev("capped", [PY, "-c", "print('+ ERROR: Host maximum execution time of 60 seconds reached')"],
                                incomplete_if=("maximum execution time",)))
    items = run(r, site)
    assert items["capped"]["status"] == "failed" and "stopped early" in items["capped"]["message"]
    assert store.load(site.name, "capped") is None


def test_pause_setting_is_validated(tmp_path):
    from wstg import config
    base = {"WSTG_EVIDENCE_ROOT": str(tmp_path / "e"), "WSTG_DB_PATH": str(tmp_path / "d.db")}
    assert config.load({**base, "WSTG_PAUSE": "2"}, check_repo=False).pause == 2
    assert config.load(base, check_repo=False).pause == 0
    for bad in ("-1", "61", "x"):
        with pytest.raises(config.ConfigError):
            config.load({**base, "WSTG_PAUSE": bad}, check_repo=False)


def test_stop_item_kills_only_that_command_and_goes_on(cfg, db, site):
    import threading
    r, store = make(cfg, db, ev("slow", [PY, "-c", "import time; print('started', flush=True); time.sleep(60)"], timeout=120),
                    ev("next", [PY, "-c", "print('ok')"]))
    job = rmod.enqueue(db, r.cat, site, "light", "test")
    assert r.claim() == job
    assert not rmod.stop_item(db, job, 1, "test")          # nothing running yet
    th = threading.Thread(target=r.run_job, args=(job,))
    th.start()
    deadline = time.monotonic() + 20
    while not rmod.stop_item(db, job, 1, "test"):
        assert time.monotonic() < deadline
        time.sleep(0.2)
    th.join(30)
    assert not th.is_alive()
    items = {i["evidence_id"]: i for i in rmod.job_items(db, job)}
    assert items["slow"]["status"] == "cancelled" and "stopped by a tester" in items["slow"]["message"]
    assert items["next"]["status"] == "complete"
    assert rmod.last_job(db, site)["status"] == "done"
    # the stopped evidence is kept as a failed version, never complete
    assert store.load(site.name, "slow") is None
    assert rmod.last_attempt(db, site, "slow")["status"] == "cancelled"


def test_single_evidence_job_and_collect_again(cfg, db, site):
    r, store = make(cfg, db, ev("a", [PY, "-c", "print('a')"]), ev("b", [PY, "-c", "print('b')"], level="full"))
    job = rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="b")
    assert rmod.last_job(db, site)["mode"] == "full"                  # the evidence's own level
    assert r.claim() == job and r.run_job(job) == "done"
    assert [(i["evidence_id"], i["status"]) for i in rmod.job_items(db, job)] == [("b", "complete")]
    assert store.load(site.name, "a") is None and store.load(site.name, "b").version == 1
    # without force a collected evidence is skipped; with force a new version is added
    job = rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="b")
    r.claim(); r.run_job(job)
    assert rmod.job_items(db, job)[0]["status"] == "skipped"
    job = rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="b", force=True)
    r.claim(); r.run_job(job)
    assert rmod.job_items(db, job)[0]["status"] == "complete" and store.load(site.name, "b").version == 2
    with pytest.raises(rmod.RunError, match="not automatic evidence"):
        rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="nope")


def test_after_capture_evidence_waits_for_its_capture(cfg, db, site):
    har = catmod.Evidence(id="har-timeout", title="HAR", target_type="fqdn", kind="manual")
    timing = ev("session-timeout", [PY, "-c", "print('measured')"], level="full",
                inputs=("har-timeout",), after_capture="timeout")
    plain = ev("plain", [PY, "-c", "print('x')"])
    r, store = make(cfg, db, har, timing, plain)
    # never part of a bulk run
    assert [e.id for e in rmod.plan(r.cat, site, "full")] == ["plain"]
    # refused on its own until har-browse holds the timeout capture
    ready, note = rmod.capture_status(cfg, site, timing)
    assert not ready and "uv run wstg capture www.example.com --role timeout" in note
    with pytest.raises(rmod.RunError, match="waiting for a timeout capture"):
        rmod.enqueue(db, r.cat, site, "", "test", evidence_id="session-timeout", cfg=cfg)
    store.add_file(site, "har-timeout", b'{"log": {"entries": []}}', "timeout-active-20260101-1200.har", "", "test")
    assert not rmod.capture_status(cfg, site, timing)[0]          # the active session alone is not enough
    store.add_file(site, "har-timeout", b'{"log": {"entries": []}}', "timeout-20260101-1300.har", "", "test")
    assert rmod.capture_status(cfg, site, timing)[0]
    job = rmod.enqueue(db, r.cat, site, "", "test", evidence_id="session-timeout", cfg=cfg)
    assert r.claim() == job
    r.run_job(job)
    assert rmod.job_items(db, job)[0]["status"] == "complete"


def test_mutating_evidence_is_excluded_from_bulk_runs(cfg, db, site):
    recon = ev("recon-get", [PY, "-c", "print('ok')"], level="full")
    change = ev("change-put", [PY, "-c", "print('ok')"], level="full",
                mutating=True, load_note="PUT creates a file.")
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in (recon, change)})
    ids_light = [e.id for e in rmod.plan(cat, site, "light")]
    ids_full = [e.id for e in rmod.plan(cat, site, "full")]
    assert "change-put" not in ids_full and "change-put" not in ids_light
    assert "recon-get" in ids_full


def test_mutating_single_collection_needs_agreement(cfg, db, site):
    change = ev("change-put", [PY, "-c", "print('ok')"], level="full",
                mutating=True, load_note="PUT creates a file.")
    r, _ = make(cfg, db, change)
    with pytest.raises(rmod.RunError, match="may change the target"):
        rmod.enqueue(r.db, r.cat, site, "full", "test", evidence_id="change-put")
    # With the owner's agreement it is queued.
    job = rmod.enqueue(r.db, r.cat, site, "full", "test", evidence_id="change-put", agreed=True)
    assert job


def test_active_mode_batches_active_probes_with_agreement(cfg, db, site):
    recon = ev("recon-get", [PY, "-c", "print('ok')"], level="full")
    probe = ev("probe-active", [PY, "-c", "print('ok')"], level="active", passive=False,
               load_note="Sends active payloads; agree the window.")
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in (recon, probe)})
    # Active evidence is excluded from the read-only recon runs...
    assert "probe-active" not in [e.id for e in rmod.plan(cat, site, "light")]
    assert "probe-active" not in [e.id for e in rmod.plan(cat, site, "full")]
    # ...and is exactly what the active run collects.
    assert [e.id for e in rmod.plan(cat, site, "active")] == ["probe-active"]
    r, _ = make(cfg, db, recon, probe)
    with pytest.raises(rmod.RunError, match="agreement"):
        rmod.enqueue(r.db, r.cat, site, "active", "test")
    job = rmod.enqueue(r.db, r.cat, site, "active", "test", agreed=True)
    assert [i["evidence_id"] for i in rmod.job_items(db, job)] == ["probe-active"]


def test_recover_leaves_a_live_worker_alone(cfg, db, site):
    """`wstg collect --run` or a second worker must not interrupt a long job
    (session-timeout runs for hours) of the live worker, nor delete its temp folder."""
    import subprocess as sp
    r, store = make(cfg, db, ev("a", [PY, "-c", "print(1)"]), ev("b", [PY, "-c", "print(2)"]))
    job = rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="a")
    other = sp.Popen([PY, "-c", "import time; time.sleep(30)"])
    try:
        r.claim()
        with db.tx() as conn:   # the job belongs to another live process on this host
            conn.execute("UPDATE jobs SET worker = ? WHERE id = ?", (f"{socket.gethostname()}:{other.pid}", job))
            conn.execute("UPDATE job_items SET status = 'running' WHERE job_id = ?", (job,))
        tmp = store.begin(site, "a")
        os.utime(tmp, (0, 0))
        assert r.recover() == []
        assert rmod.last_job(db, site)["status"] == "running" and tmp.exists()
        assert r.claim(job) is None       # the CLI never takes a job that is not queued
    finally:
        other.kill()
        other.wait()
    # the process is gone: the job is interrupted and its temp folder removed
    assert r.recover() == [job]
    assert rmod.last_job(db, site)["status"] == "interrupted" and not tmp.exists()


def test_recover_stale_heartbeat(cfg, db, site):
    r, store = make(cfg, db, ev("a", [PY, "-c", "print(1)"]))
    job = rmod.enqueue(db, r.cat, site, "light", "test")
    r.claim()
    with db.tx() as conn:   # another host, heartbeat fresh: alive
        conn.execute("UPDATE jobs SET worker = 'elsewhere.test:1' WHERE id = ?", (job,))
    assert r.recover() == []
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET heartbeat_at = '2000-01-01T00:00:00Z' WHERE id = ?", (job,))
    assert r.recover() == [job]


# ---- stale evidence: an input got a newer version after the evidence was collected ----

def _har(store, site, name="user-20260101-1200.har"):
    return store.add_file(site, "har-browse", b'{"log": {"entries": []}}', name, "", "test")


def _stale_job(r, site, store, mode="full", **kw):
    job, evs, notes = rmod.enqueue_stale(r.db, r.cat, store, r.cfg, site, mode, "test", **kw)
    assert r.claim() == job
    r.run_job(job)
    return {i["evidence_id"]: i for i in rmod.job_items(r.db, job)}, notes


def test_collect_records_input_versions_and_stale_job_collects_dependents(cfg, db, site):
    har = catmod.Evidence(id="har-browse", title="HAR", target_type="fqdn", kind="manual")
    reads = ev("reads-har", [PY, "-c", "print('x')", "{ev:har-browse}"], level="full", inputs=("har-browse",))
    second = ev("reads-reads", [PY, "-c", "print('y')", "{ev:reads-har}"], level="full", inputs=("reads-har",))
    other = ev("other", [PY, "-c", "print('z')"], level="full")
    r, store = make(cfg, db, har, reads, second, other)
    _har(store, site)
    items = run(r, site, "full")
    assert {k: v["status"] for k, v in items.items()} == {"other": "complete", "reads-har": "complete",
                                                          "reads-reads": "complete"}
    v = store.load(site.name, "reads-har")
    assert v.meta["inputs"] == {"har-browse": {"owner": site.name, "version": 1}}
    assert store.load(site.name, "reads-reads").meta["inputs"]["reads-har"]["version"] == 1
    assert rmod.stale_inputs(store, r.cat, site, reads) == []
    with pytest.raises(rmod.RunError, match="no stale evidence"):
        rmod.enqueue_stale(db, r.cat, store, cfg, site, "full", "test")
    # a new capture: reads-har is stale; reads-reads goes stale once reads-har is collected again
    _har(store, site, "user-20260102-1200.har")
    assert rmod.stale_inputs(store, r.cat, site, reads) == ["har-browse"]
    assert rmod.stale_inputs(store, r.cat, site, second) == []
    plan, _ = rmod.stale_plan(r.cat, store, cfg, site, "full", from_ids=("har-browse",))
    assert [e.id for e in plan] == ["reads-har", "reads-reads"]           # other is not a dependent
    items, _ = _stale_job(r, site, store, from_ids=("har-browse",))
    assert items["reads-har"]["status"] == "complete" and "newer than the one it read" in items["reads-har"]["message"]
    assert items["reads-reads"]["status"] == "complete" and "updated in this job" in items["reads-reads"]["message"]
    assert store.load(site.name, "reads-har").meta["inputs"]["har-browse"]["version"] == 2
    assert store.load(site.name, "reads-har").version == 2 and store.load(site.name, "other").version == 1
    assert rmod.stale_inputs(store, r.cat, site, reads) == [] and rmod.stale_inputs(store, r.cat, site, second) == []
    # light mode keeps light-level evidence only
    _har(store, site, "user-20260103-1200.har")
    assert rmod.stale_plan(r.cat, store, cfg, site, "light")[0] == []


def test_interrupted_stale_job_goes_on_with_what_is_still_stale(cfg, db, site):
    har = catmod.Evidence(id="har-browse", title="HAR", target_type="fqdn", kind="manual")
    a = ev("a", [PY, "-c", "print('a')", "{ev:har-browse}"], level="full", inputs=("har-browse",), est=1)
    b = ev("b", [PY, "-c", "print('b')", "{ev:har-browse}"], level="full", inputs=("har-browse",), est=2)
    r, store = make(cfg, db, har, a, b)
    _har(store, site)
    run(r, site, "full")
    _har(store, site, "user-20260102-1200.har")
    # a was collected again before the job stopped; the next stale job runs b only
    job, evs, _ = rmod.enqueue_stale(db, r.cat, store, cfg, site, "full", "test")
    assert [e.id for e in evs] == ["a", "b"]
    r.collect(site, a)
    rmod.cancel(db, job, "test")
    assert [e.id for e in rmod.stale_plan(r.cat, store, cfg, site, "full")[0]] == ["b"]
    # an item that is up to date by the time a stale job reaches it is skipped
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET status = 'cancelled' WHERE id = ?", (job,))
    job, _, _ = rmod.enqueue_stale(db, r.cat, store, cfg, site, "full", "test")
    with db.tx() as conn:
        conn.execute("INSERT INTO job_items (job_id, seq, evidence_id, status) VALUES (?, 0, 'a', 'pending')", (job,))
    r.claim(); r.run_job(job)
    st = {i["evidence_id"]: i["status"] for i in rmod.job_items(db, job)}
    assert st == {"a": "skipped", "b": "complete"}


def test_version_without_recorded_inputs_is_compared_by_date(cfg, db, site):
    har = catmod.Evidence(id="har-browse", title="HAR", target_type="fqdn", kind="manual")
    reads = ev("reads-har", [PY, "-c", "print('x')"], level="full", inputs=("har-browse",))
    r, store = make(cfg, db, har, reads)
    tmp = store.begin(site, "reads-har")
    (tmp / "out.txt").write_text("old\n")
    v = store.commit(site, "reads-har", tmp, source="auto", actor="test", summary="old",
                     items=[evmod.Item(type="text", file="out.txt", sha256="", size=0)])
    assert "inputs" not in v.meta
    assert rmod.stale_inputs(store, r.cat, site, reads) == []          # no input collected
    meta = v.path / "meta.json"
    import json
    d = json.loads(meta.read_text()); d["created_at"] = "2000-01-01T00:00:00Z"; meta.write_text(json.dumps(d))
    _har(store, site)
    assert rmod.stale_inputs(store, r.cat, site, reads) == ["har-browse"]


def test_stale_plan_leaves_out_mutating_and_waiting_captures(cfg, db, site):
    har = catmod.Evidence(id="har-browse", title="HAR", target_type="fqdn", kind="manual")
    mut = ev("mut", [PY, "-c", "print('m')"], level="full", inputs=("har-browse",), mutating=True)
    login = ev("needs-login", [PY, "-c", "print('l')"], level="full", inputs=("har-browse",), after_capture="login")
    r, store = make(cfg, db, har, mut, login)
    _har(store, site, "user-20260101-1200.har")
    for e in (mut, login):
        r.collect(site, e)
    _har(store, site, "anon-20260102-1200.har")
    # still a logged-in capture: needs-login is ready; mut needs the owner's agreement
    plan, notes = rmod.stale_plan(r.cat, store, cfg, site, "full")
    assert [e.id for e in plan] == ["needs-login"] and any("mut is stale but may change" in n for n in notes)
    assert [e.id for e in rmod.stale_plan(r.cat, store, cfg, site, "full", agreed=True)[0]] == ["mut", "needs-login"]


def test_curl_fail_retry_records_a_5xx_as_failed(cfg, db, site):
    """A curl collection like ct-crtsh/wayback must not store a 502/503 error page as a
    complete result: --fail makes the 5xx a non-zero exit, so the runner records it failed
    (and resumable) and no error page is kept as valid evidence."""
    import shutil
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    if not shutil.which("curl"):
        pytest.skip("curl not installed")

    class Always503(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"<html>502 Bad Gateway from a shared public service</html>"
            self.send_response(503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Always503)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/q"
    try:
        argv = ["curl", "-sS", "--fail", "--retry", "1", "--retry-delay", "0", "--retry-all-errors",
                "--max-time", "10", "-o", "{out}/result.json", "-w", "%{http_code}\n", url]
        r, store = make(cfg, db, ev("crtsh-like", argv, files=("result.json",)))
        items = run(r, site)
        assert items["crtsh-like"]["status"] == "failed"              # not complete
        assert store.load(site.name, "crtsh-like") is None            # no latest version served
        v = store.history(site, "crtsh-like")[0]
        assert v["status"] == "failed"
    finally:
        srv.shutdown()


def test_bulk_recollect_with_force_reruns_completed_evidence(cfg, db, site):
    """The bulk run skips a completed evidence by default; with force=True (the web
    "Collect again" checkbox) it collects every evidence of the mode again, keeping the
    earlier versions - used to re-run a whole tier after a probe is fixed."""
    r, store = make(cfg, db, ev("hello", [PY, "-c", "print('x')"]))
    assert run(r, site)["hello"]["status"] == "complete"
    # default bulk run: already-collected is skipped, no new version
    assert run(r, site)["hello"]["status"] == "skipped"
    assert [h["version"] for h in store.history(site, "hello")] == [1]
    # force bulk run: collected again, a second version is added
    job = rmod.enqueue(r.db, r.cat, site, "light", "test", force=True)
    assert r.claim() == job
    r.run_job(job)
    item = {i["evidence_id"]: i for i in rmod.job_items(r.db, job)}["hello"]
    assert item["status"] == "complete"
    assert [h["version"] for h in store.history(site, "hello")] == [2, 1]


def test_collection_is_skipped_per_tag(cfg, db, site):
    from wstg import tags as tagmod
    r, store = make(cfg, db,
                    ev("a", [PY, "-c", "print('a')"]),
                    ev("b", [PY, "-c", "import sys; print(open(sys.argv[1] + '/stdout.txt').read().strip() + 'b')",
                             "{ev:a}"], inputs=("a",)))
    assert {k: v["status"] for k, v in run(r, site).items()} == {"a": "complete", "b": "complete"}
    tagmod.create(db, site, "cf-off", "test")
    tagmod.create(db, site, "cf-on", "test")
    store.tag_latest(site, "cf-off", "test")
    store.select_tag(site, "cf-off", "test")
    assert {k: v["status"] for k, v in run(r, site).items()} == {"a": "skipped", "b": "skipped"}

    # collected under cf-off is not collected under cf-on: both run again, and b reads the cf-on a
    store.select_tag(site, "cf-on", "test")
    assert rmod.last_attempt(db, site, "a") is None
    items = run(r, site)
    assert {k: v["status"] for k, v in items.items()} == {"a": "complete", "b": "complete"}
    assert db.one("SELECT tag FROM jobs ORDER BY id DESC")["tag"] == "cf-on"
    b = store.load(site.name, "b")
    assert b.version == 2 and b.meta["inputs"]["a"]["version"] == 2 and b.meta["tag"] == "cf-on"
    assert rmod.stale_inputs(store, r.cat, site, r.cat.evidence["b"]) == []
    assert rmod.last_attempt(db, site, "a")["status"] == "complete"
    assert {k: v["status"] for k, v in run(r, site).items()} == {"a": "skipped", "b": "skipped"}

    # one evidence again under cf-off: the cf-on versions stay as they are
    store.select_tag(site, "cf-off", "test")
    assert store.load(site.name, "a").version == 1
    job = rmod.enqueue(db, r.cat, site, "light", "test", evidence_id="a", force=True)
    assert r.claim() == job
    r.run_job(job)
    assert store.load(site.name, "a").version == 3
    assert {h["version"]: h["tags"] for h in store.history(site, "a")} == {1: ["cf-off"], 2: ["cf-on"], 3: ["cf-off"]}
    # b under cf-off read a v1; a is now v3 there, so b is stale under cf-off only
    assert rmod.stale_inputs(store, r.cat, site, r.cat.evidence["b"]) == ["a"]
    store.select_tag(site, "cf-on", "test")
    assert store.load(site.name, "a").version == 2
    assert rmod.stale_inputs(store, r.cat, site, r.cat.evidence["b"]) == []
