"""Browser capture started from the web (capture_run.py, Tools tab), without a real browser."""
import json
import os
import threading
import time
from datetime import date, timedelta

import pytest
from conftest import csrf_of

from wstg import capture as cap
from wstg import capture_run as crun
from wstg import cli
from wstg import evidence as evmod
from wstg import targets as tm


@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL_COMMAND = crun.command


@pytest.fixture
def sleeper(monkeypatch):
    """crun.start runs `sleep` instead of wstg capture; records the real command."""
    seen = []

    def command(t, role, url, stop, actor="web", cdp="", builtin=False, rewarm=False):
        seen.append(REAL_COMMAND(t, role, url, stop, actor, cdp, builtin, rewarm))
        return ["sleep", "30"]
    monkeypatch.setattr(crun, "command", command)
    return seen


def test_start_status_stop_and_kill(cfg, site, sleeper):
    st = crun.start(cfg, site, role="logout", url="", actor="admin")
    try:
        assert "--stop-file" in sleeper[0] and sleeper[0][sleeper[0].index("--role") + 1] == "logout"
        assert sleeper[0][sleeper[0].index("--actor") + 1] == "admin"
        cur = crun.status(cfg, site)
        assert cur["running"] and cur["role"] == "logout" and cur["pid"] == st["pid"]
        assert "started" in cur["log"] and "display" in cur["log"]
        with pytest.raises(crun.CaptureRunError):
            crun.start(cfg, site, role="user", url="", actor="admin")      # one at a time
        crun.request_stop(cfg, site, "save")
        assert (crun.folder(cfg, site) / "stop").read_text() == "save"
        assert crun.status(cfg, site)["stop_request"] == "save" and not crun.status(cfg, site)["can_kill"]
    finally:
        crun.kill(cfg, site)
    for _ in range(50):
        if not crun.status(cfg, site)["running"]:
            break
        time.sleep(0.1)
    assert not crun.status(cfg, site)["running"]
    with pytest.raises(crun.CaptureRunError):
        crun.request_stop(cfg, site, "save")


def test_display_env(cfg, monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(crun, "_systemd_display", lambda: "")
    monkeypatch.setattr(crun, "_own_x_display", lambda: "")
    assert crun.display_env(cfg)["DISPLAY"] == ":0"
    monkeypatch.setattr(crun, "_own_x_display", lambda: ":11")
    assert crun.pick_display(cfg) == (":11", "this user's X server")
    monkeypatch.setattr(crun, "_systemd_display", lambda: ":10.0")      # an xrdp desktop session
    assert crun.pick_display(cfg)[0] == ":10.0"
    monkeypatch.setenv("DISPLAY", ":1")
    assert crun.display_env(cfg)["DISPLAY"] == ":1"
    import dataclasses
    assert crun.pick_display(dataclasses.replace(cfg, capture_display=":5")) == (":5", "WSTG_CAPTURE_DISPLAY")


def test_own_x_display_reads_the_users_socket(tmp_path):
    d = tmp_path / "x11"
    d.mkdir()
    assert crun._own_x_display(d) == ""
    (d / "X10").write_text("")                       # owned by this user, like an xrdp Xorg
    assert crun._own_x_display(d) == ":10"
    (d / "X12").write_text("")
    assert crun._own_x_display(d) == ""              # two of them: not guessed
    assert crun._own_x_display(tmp_path / "none") == ""


def test_wait_for_stop_file(tmp_path):
    stop = tmp_path / "stop"
    threading.Timer(0.2, lambda: stop.write_text("save")).start()
    t0 = time.monotonic()
    crun.wait_for_stop_file(stop, poll=0.05)()
    assert stop.exists() and time.monotonic() - t0 < 5


def _fake_drive(url, har_path, state_path, *, headless, on_request, wait, proxy=""):
    on_request(url)
    wait()
    har_path.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": url, "cookies": [], "headers": []}, "response": {"headers": []}}]}}))


@pytest.mark.parametrize("how", ["save", "discard"])
def test_cli_capture_with_stop_file(cfg, db, site, monkeypatch, tmp_path, how):
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    monkeypatch.setattr(cap, "_drive", _fake_drive)
    stop = tmp_path / "stop"
    threading.Timer(0.3, lambda: stop.write_text(how)).start()
    rc = cli.main(["capture", "www.example.com", "--role", "logout", "--no-launch-chrome",
                   "--stop-file", str(stop), "--actor", "alice"])
    ver = evmod.Store(cfg, db).load("www.example.com", "har-logout")
    if how == "save":
        assert rc == 0 and ver and ver.items[0].file.endswith(".har")
    else:
        assert rc == 2 and ver is None


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_web_capture_page(admin_client, guest_client, cfg, site, sleeper):
    page = admin_client.get("/t/www.example.com/tools/capture?role=timeout").get_data(as_text=True)
    assert "Start capture" in page and 'value="timeout" id="role-timeout" checked' in page
    # the walk checklist (so testers do not have to recapture) covers the HAR-reading tests
    assert "While you walk" in page and "wstg01" in page
    assert "state-changing" in page and "search box" in page and "log out in this walk" in page
    assert "Browser capture" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    assert "Start capture" not in guest_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert post(guest_client, "/t/www.example.com/tools/capture/start", role="user").status_code == 403
    # out-of-scope start URL and a bad role are refused
    post(admin_client, "/t/www.example.com/tools/capture/start", role="user", url="https://evil.example.net/")
    post(admin_client, "/t/www.example.com/tools/capture/start", role="a b")
    assert crun.status(cfg, site) is None and not sleeper
    r = post(admin_client, "/t/www.example.com/tools/capture/start", role="user")
    assert r.status_code == 302
    try:
        page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
        assert "Capture running" in page and "Stop and save" in page and 'http-equiv="refresh"' in page
        post(admin_client, "/t/www.example.com/tools/capture/stop", how="save")
        page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
        assert "Stop requested (save)" in page and ">Stop and save</button>" not in page
    finally:
        crun.kill(cfg, site)


def test_links_to_the_capture_tool(admin_client, site):
    page = admin_client.get("/t/www.example.com/evidence/har-logout").get_data(as_text=True)
    assert "/t/www.example.com/tools/capture?role=logout" in page
    page = admin_client.get("/t/www.example.com/auto").get_data(as_text=True)
    assert "/t/www.example.com/tools/capture?role=" in page


def test_command_includes_cdp_when_attaching(site, tmp_path):
    argv = crun.command(site, "user", "", tmp_path / "stop", "web", "http://127.0.0.1:9222")
    assert "--cdp" in argv and argv[argv.index("--cdp") + 1] == "http://127.0.0.1:9222"
    assert "--cdp" not in crun.command(site, "user", "", tmp_path / "stop", "web")


def test_web_capture_start_passes_cdp(admin_client, cfg, site, monkeypatch):
    seen = {}
    monkeypatch.setattr(crun, "start", lambda cfg, t, **kw: seen.update(kw) or {"pid": 1})
    r = post(admin_client, "/t/www.example.com/tools/capture/start", role="user", cdp="http://127.0.0.1:9222")
    assert r.status_code in (200, 302)
    assert seen.get("cdp") == "http://127.0.0.1:9222"


def test_web_capture_start_rejects_a_bad_cdp_url(admin_client, cfg, site, monkeypatch):
    called = []
    monkeypatch.setattr(crun, "start", lambda *a, **k: called.append(1) or {"pid": 1})
    post(admin_client, "/t/www.example.com/tools/capture/start", role="user", cdp="javascript:alert(1)")
    assert not called                       # the invalid attach URL is refused before starting


def test_command_defaults_to_real_chrome_and_can_opt_out(site, tmp_path):
    # default: real Chrome (no flag - the CLI launches it unless told not to)
    argv = crun.command(site, "user", "", tmp_path / "stop", "web")
    assert "--no-launch-chrome" not in argv and "--cdp" not in argv
    # opt out to the built-in browser
    assert "--no-launch-chrome" in crun.command(site, "user", "", tmp_path / "stop", "web", "", builtin=True)
    # an explicit attach URL takes precedence over the opt-out
    argv2 = crun.command(site, "user", "", tmp_path / "stop", "web", "http://127.0.0.1:9222", True)
    assert "--cdp" in argv2 and "--no-launch-chrome" not in argv2


def test_web_capture_start_passes_builtin_opt_out(admin_client, cfg, site, monkeypatch):
    seen = {}
    monkeypatch.setattr(crun, "start", lambda cfg, t, **kw: seen.update(kw) or {"pid": 1})
    post(admin_client, "/t/www.example.com/tools/capture/start", role="user", builtin="1")
    assert seen.get("builtin") is True and not seen.get("cdp")


def test_rewarm_is_a_troubleshooting_option(admin_client, cfg, site, monkeypatch, tmp_path):
    assert "--rewarm" in crun.command(site, "user", "", tmp_path / "stop", "web", rewarm=True)
    assert "--rewarm" not in crun.command(site, "user", "", tmp_path / "stop", "web", builtin=True, rewarm=True)
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert page.index("<summary>Troubleshooting</summary>") < page.index('name="rewarm"') < page.index('name="builtin"')
    seen = {}
    monkeypatch.setattr(crun, "start", lambda cfg, t, **kw: seen.update(kw) or {"pid": 1})
    post(admin_client, "/t/www.example.com/tools/capture/start", role="user", rewarm="1")
    assert seen.get("rewarm") is True
    seen.clear()
    post(admin_client, "/t/www.example.com/tools/capture/start", role="user", rewarm="1", builtin="1")
    assert seen.get("rewarm") is False and seen.get("builtin") is True      # the built-in browser has no warm-up




def test_status_tells_the_warm_up_apart(cfg, site, monkeypatch):
    d = crun.folder(cfg, site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": os.getpid(), "role": "user", "started_ts": 0}))
    (d / "capture.log").write_text("# started\n  opening /usr/bin/google-chrome on the profile for warm-up (profile p)\n")
    assert crun.status(cfg, site)["warming"] and not crun.status(cfg, site)["recording"]
    with open(d / "capture.log", "a") as f:
        f.write("  launching /usr/bin/google-chrome with a debugging port (profile p)\n")
    assert not crun.status(cfg, site)["warming"] and crun.status(cfg, site)["recording"]


def test_page_shows_the_profile_state_and_the_warm_up_phase(admin_client, cfg, site, monkeypatch):
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "warm-up first" in page                                    # brand-new profiles
    cap.mark_warmed(cap.profile_for(cfg, site, "user"))
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "warmed</span>" in page
    d = crun.folder(cfg, site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": os.getpid(), "role": "user", "started_ts": 0}))
    (d / "capture.log").write_text("  opening chrome on the profile for warm-up (profile p)\n")
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "NOT RECORDING" in page and "RECORDING.</b> Walk" not in page
    with open(d / "capture.log", "a") as f:
        f.write("  launching chrome with a debugging port (profile p)\n")
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "NOT RECORDING" not in page and "RECORDING.</b> Walk" in page


def test_warm_up_done_button(admin_client, cfg, site, tmp_path):
    d = crun.folder(cfg, site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": os.getpid(), "role": "user", "started_ts": 0}))
    (d / "capture.log").write_text("  opening chrome on the profile for warm-up (profile p)\n")
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert 'value="proceed"' in page
    post(admin_client, "/t/www.example.com/tools/capture/stop", how="proceed")
    assert (d / crun.PROCEED).is_file() and not (d / "stop").exists()
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "starting the recording" in page and 'value="proceed"' not in page
    wait = crun.wait_for_warm_up_end(d / "stop", poll=0.01)
    assert wait() == "proceed"
    (d / crun.PROCEED).unlink()
    (d / "stop").write_text("discard")
    assert wait() == "stop"
    with open(d / "capture.log", "a") as f:                       # recording: no warm-up to end
        f.write("  launching chrome with a debugging port (profile p)\n")
    with pytest.raises(crun.CaptureRunError):
        crun.request_proceed(cfg, site)


def test_kill_is_offered_only_when_the_capture_stopped_progressing(admin_client, cfg, site, monkeypatch):
    d = crun.folder(cfg, site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": os.getpid(), "role": "user", "started_ts": 0}))
    (d / "capture.log").write_text("  A browser window has opened.\n  > stop: writing the HAR\n"
                                   "  > stop: storing the HAR (31.0 MB) as har-browse\n")
    (d / "stop").write_text("save")
    old = time.time() - 120
    os.utime(d / "stop", (old, old))
    st = crun.status(cfg, site)                  # 2 min after Stop, the log just moved: storing
    assert st["step"].startswith("storing the HAR") and not st["can_kill"]
    page = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "Now:</b> storing the HAR" in page and 'value="kill"' not in page
    stale = time.time() - 900                    # no log line and no CPU time for 15 min: stuck
    os.utime(d / "capture.log", (stale, stale))
    monkeypatch.setattr(crun, "_cpu_ticks", lambda pid: 42)
    (d / "cpu.json").write_text(json.dumps({"pid": os.getpid(), "cpu": 42, "at": stale}))
    assert crun.status(cfg, site)["can_kill"]
    monkeypatch.setattr(crun, "_cpu_ticks", lambda pid: 43)   # it used CPU since: working again
    assert not crun.status(cfg, site)["can_kill"]
