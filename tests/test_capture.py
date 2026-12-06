"""Browser HAR capture (src/wstg/capture.py), with a fake browser driver.

The driver is replaced so no real Chromium or Playwright is needed: tests cover
the scope checks, that the recorded HAR and storage state land as a new
har-browse version, and that out-of-scope hosts are reported.
"""
import json
from datetime import date, timedelta

import os

import pytest

from wstg import capture as cap
from wstg import evidence as evmod
from wstg import targets as tm


@pytest.fixture
def store(cfg, db):
    return evmod.Store(cfg, db)


def _authorize(db, target):
    today = date.today()
    tm.update_scope(db, target, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)),
                    valid_until=str(today + timedelta(days=30)), actor="test")


@pytest.fixture
def site(db, cfg):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    _authorize(db, t)
    return tm.get(db, "www.example.com")


def _har(entries):
    return {"log": {"version": "1.2", "entries": entries}}


def fake_drive(contacts=("https://www.example.com/", "https://cdn.other.test/a.js")):
    """Build a drive() stand-in that writes a HAR + state and reports `contacts`."""
    def drive(url, har_path, state_path, *, headless, on_request, proxy=""):
        for c in contacts:
            on_request(c)
        har_path.write_text(json.dumps(_har([
            {"request": {"method": "GET", "url": url, "cookies": [], "headers": [], "postData": {}},
             "response": {"headers": [{"name": "Set-Cookie", "value": "SID=secret; Path=/"}]}},
        ])))
        state_path.write_text(json.dumps({"cookies": [{"name": "SID", "value": "secret"}], "origins": []}))
    return drive


def test_a_walk_that_cannot_be_stored_is_kept(cfg, db, store, site, monkeypatch, capsys):
    """Storing failed after the walk was recorded (e.g. its temp folder vanished): the recorded
    files are kept under _capture/unsaved-* instead of being thrown away."""
    def boom(*a, **k):
        raise FileNotFoundError("meta.json")
    monkeypatch.setattr(store, "add_file", boom)
    with pytest.raises(FileNotFoundError):
        cap.record_session(cfg, db, store, site, role="user", drive=fake_drive())
    kept = list((tm.evidence_dir(cfg, site) / "_capture").glob("unsaved-user-*"))
    assert len(kept) == 1 and list(kept[0].glob("*.har"))
    assert "NOT stored" in capsys.readouterr().out


def test_capture_stores_har_and_state_as_har_browse(cfg, db, store, site):
    res = cap.record_session(cfg, db, store, site, role="user", drive=fake_drive())
    ver = store.load("www.example.com", "har-browse")
    assert ver is not None
    files = [i.file for i in ver.items]
    assert any(f.endswith(".har") for f in files)
    assert any(f.endswith(".json") for f in files)     # storage state kept too
    assert res["state_file"] and res["state_file"].endswith(".json")
    # the .har is readable by the analyser and the glob used in the scenarios
    har = [i for i in ver.items if i.file.endswith(".har")][0]
    text = (ver.path / har.file).read_text()
    assert json.loads(text)["log"]["entries"]


def test_capture_flags_out_of_scope_hosts(cfg, db, store, site):
    res = cap.record_session(cfg, db, store, site, drive=fake_drive())
    assert "www.example.com" in res["in_scope_hosts"]
    assert res["out_of_scope_hosts"] == ["cdn.other.test"]


def test_capture_only_in_scope_when_no_third_party(cfg, db, store, site):
    res = cap.record_session(cfg, db, store, site,
                             drive=fake_drive(contacts=("https://www.example.com/x",)))
    assert res["out_of_scope_hosts"] == []


def test_capture_refuses_domain_target(cfg, db, store):
    tm.create(db, cfg, "example.com", "domain")
    dom = tm.get(db, "example.com")
    with pytest.raises(cap.CaptureError):
        cap.record_session(cfg, db, store, dom, drive=fake_drive())


def test_capture_refuses_unauthorized_scope(cfg, db, store):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    # default scope has no authorization reference / validity period
    with pytest.raises(tm.ScopeError):
        cap.record_session(cfg, db, store, tm.get(db, "www.example.com"), drive=fake_drive())


def test_capture_refuses_start_url_out_of_scope(cfg, db, store, site):
    with pytest.raises(tm.ScopeError):
        cap.record_session(cfg, db, store, site, start_url="https://evil.test/",
                           drive=fake_drive())


def test_capture_errors_when_no_har_recorded(cfg, db, store, site):
    def drive(url, har_path, state_path, *, headless, on_request, proxy=""):
        pass   # writes nothing
    with pytest.raises(cap.CaptureError):
        cap.record_session(cfg, db, store, site, drive=drive)


def test_dedicated_roles_go_to_their_own_evidence():
    from wstg import capture as capmod
    assert capmod.evidence_for_role("user") == "har-browse"
    assert capmod.evidence_for_role("anon") == "har-browse"
    assert capmod.evidence_for_role("logout") == "har-logout"
    assert capmod.evidence_for_role("timeout") == "har-timeout"
    assert capmod.evidence_for_role("timeout-active") == "har-timeout"


def test_capture_stores_dom_snapshots_when_recorded(cfg, db, store, site):
    base = fake_drive()

    def drive(url, har_path, state_path, *, headless, on_request, proxy=""):
        base(url, har_path, state_path, headless=headless, on_request=on_request)
        cap.dom_path_for(har_path).write_text(json.dumps({"url": url, "html": "<!-- x -->"}) + "\n")
    res = cap.record_session(cfg, db, store, site, role="user", drive=drive)
    assert res["dom_file"] and res["dom_file"].startswith("dom-user-")
    ver = store.load("www.example.com", "har-browse")
    assert any(i.file.endswith(".jsonl") for i in ver.items)


def test_capture_uses_the_configured_proxy(cfg, db, store, site):
    import dataclasses
    seen = []
    base = fake_drive()

    def drive(url, har_path, state_path, *, headless, on_request, proxy=""):
        seen.append(proxy)
        base(url, har_path, state_path, headless=headless, on_request=on_request)
    cap.record_session(dataclasses.replace(cfg, http_proxy="http://127.0.0.1:8080"), db, store, site, drive=drive)
    assert seen == ["http://127.0.0.1:8080"]


# ---- attach (CDP) path: the HAR is built from the browser's network events ------------

class _FakeReq:
    def __init__(self, method, url, headers, post_data=None):
        self.method, self.url = method, url
        self._headers = headers
        self.post_data = post_data

    def headers_array(self):
        return [{"name": n, "value": v} for n, v in self._headers]


class _FakeResp:
    def __init__(self, request, status, headers, body=b"", status_text="OK", body_error=False):
        self.request, self.status, self.status_text = request, status, status_text
        self._headers, self._body, self._err = headers, body, body_error

    def headers_array(self):
        return [{"name": n, "value": v} for n, v in self._headers]

    def body(self):
        if self._err:
            raise RuntimeError("Response body is unavailable for redirect responses")
        return self._body


def test_har_builder_makes_a_loadable_har(tmp_path):
    from wstg import har as harmod
    b = cap.HarBuilder()
    # a text response with a query string and a POST body
    req = _FakeReq("POST", "https://www.example.com/login?next=/home",
                   [("Content-Type", "application/x-www-form-urlencoded"), ("Cookie", "SID=abc")],
                   post_data="user=alice&pw=x")
    b.on_response(_FakeResp(req, 200,
                            [("Content-Type", "text/html"), ("Set-Cookie", "SID=new; HttpOnly")],
                            body=b"<html>hi</html>"))
    # a binary response is recorded by size only (no body stored, to keep the HAR small)
    img = _FakeReq("GET", "https://www.example.com/a.png", [])
    b.on_response(_FakeResp(img, 200, [("Content-Type", "image/png")], body=b"\x89PNG\x00\x01"))
    # a redirect, whose body is unavailable, must not break recording
    rdr = _FakeReq("GET", "https://www.example.com/old", [])
    b.on_response(_FakeResp(rdr, 302, [("Location", "https://www.example.com/new")],
                            body=b"", body_error=True))
    har = tmp_path / "s.har"
    assert b.write(har)
    entries = harmod._load(har)
    assert entries is not None and len(entries) == 3
    e0 = entries[0]
    assert e0["request"]["method"] == "POST"
    assert e0["request"]["queryString"] == [{"name": "next", "value": "/home"}]
    assert e0["request"]["postData"]["text"] == "user=alice&pw=x"
    assert harmod._body_text(e0["response"]) == "<html>hi</html>"      # text kept, searchable
    assert harmod._set_cookies(e0) == [("SID", ["httponly"])]          # Set-Cookie survives
    png = entries[1]["response"]["content"]
    assert "text" not in png and png["size"] == 6 and "body not included" in png["comment"]
    assert entries[2]["response"]["redirectURL"] == "https://www.example.com/new"


def test_har_builder_keeps_the_har_under_its_body_budget(tmp_path):
    """Text bodies are kept only up to the shared budget; the rest are recorded by size, so a
    long logged-in walk cannot push the HAR past the evidence limit."""
    from wstg import har as harmod
    b = cap.HarBuilder(body_budget=5)                 # tiny budget for the test
    req = _FakeReq("GET", "https://www.example.com/a.js", [])
    b.on_response(_FakeResp(req, 200, [("Content-Type", "application/javascript")], body=b"abc"))
    b.on_response(_FakeResp(req, 200, [("Content-Type", "application/javascript")], body=b"defghij"))
    har = tmp_path / "s.har"
    b.write(har)
    e = harmod._load(har)
    assert harmod._body_text(e[0]["response"]) == "abc"           # within budget: kept
    assert "text" not in e[1]["response"]["content"]              # over budget: dropped
    assert "over the HAR size" in e[1]["response"]["content"]["comment"]


def test_har_builder_keeps_the_later_screens_of_a_long_walk(tmp_path, monkeypatch):
    """The scripts every screen loads again are kept once and get only a share of the budget,
    and once the budget is spent a page or data response of the target still keeps its first
    part - so the screen that shows a stored value at the end of a long walk has a body."""
    from wstg import har as harmod
    monkeypatch.setattr(cap, "HAR_ASSET_SHARE", 10)
    monkeypatch.setattr(cap, "HAR_RESERVE", 8)
    monkeypatch.setattr(cap, "HAR_RESERVE_EACH", 6)
    b = cap.HarBuilder(body_budget=30, host="www.example.com")
    first = _FakeReq("GET", "https://www.google.example/gen_204", [])    # another host answers first
    b.on_response(_FakeResp(first, 200, [("Content-Type", "text/plain")], body=b"ok"))
    js = _FakeReq("GET", "https://www.example.com/lib.js", [])
    for _ in range(20):                                           # the same script on every screen
        b.on_response(_FakeResp(js, 200, [("Content-Type", "application/javascript")], body=b"var a=1;"))
    cdn = _FakeReq("GET", "https://cdn.example.net/x.js", [])
    b.on_response(_FakeResp(cdn, 200, [("Content-Type", "application/javascript")], body=b"var bb=22;"))
    page = _FakeReq("GET", "https://www.example.com/list", [])
    b.on_response(_FakeResp(page, 200, [("Content-Type", "text/html")], body=b"<td>first page</td>"))
    data = _FakeReq("POST", "https://www.example.com/ajax.ashx", [])
    b.on_response(_FakeResp(data, 200, [("Content-Type", "text/plain")], body=b"wstg02 shown here, long"))
    har = tmp_path / "s.har"
    b.write(har)
    e = harmod._load(har)
    e = e[1:]
    assert harmod._body_text(e[0]["response"]) == "var a=1;"
    assert "earlier response" in e[1]["response"]["content"]["comment"]          # kept once
    assert "share for scripts" in e[20]["response"]["content"]["comment"]        # share used up
    assert harmod._body_text(e[21]["response"]) == "<td>first page</td>"         # pages not starved
    assert harmod._body_text(e[22]["response"]) == "wstg02"                      # reserve: first part
    assert "body cut" in e[22]["response"]["content"]["comment"]


def test_dom_recorder_keeps_frames():
    class Frame:
        def __init__(self, url, html):
            self.url, self._html = url, html

        def content(self):
            return self._html

    class Page(Frame):
        frames = []
    page = Page("https://www.example.com/main", "<frameset></frameset>")
    page.frames = [page, Frame("https://www.example.com/speed.aspx", "<td>wstg01</td>"),
                   Frame("https://ads.example.net/x", "<p>ad</p>")]
    rec = cap.DomRecorder("https://www.example.com/")
    rec.snap(page)
    assert rec.pages == {"https://www.example.com/main": "<frameset></frameset>",
                         "https://www.example.com/speed.aspx": "<td>wstg01</td>"}


def test_har_builder_writes_nothing_when_no_traffic(tmp_path):
    har = tmp_path / "s.har"
    assert cap.HarBuilder().write(har) is False
    assert not har.exists()


def test_capture_slims_a_har_that_is_over_the_evidence_limit(cfg, db, store, site, monkeypatch):
    """A HAR above the evidence limit (e.g. a launch capture full of image bodies) is slimmed
    to fit rather than failing to store; it stays a loadable HAR."""
    from wstg import har as harmod
    monkeypatch.setattr(evmod, "MAX_FILE_BYTES", 4000)
    big = "A" * 6000                                   # a base64 image body, dropped by slim

    def drive(url, har_path, state_path, *, headless, on_request, proxy=""):
        on_request(url)
        har_path.write_text(json.dumps(_har([
            {"request": {"method": "GET", "url": url + "a.png", "headers": []},
             "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "image/png"}],
                          "content": {"size": 4500, "mimeType": "image/png", "text": big, "encoding": "base64"}}},
        ])))
    res = cap.record_session(cfg, db, store, site, role="user", drive=drive)
    ver = store.load("www.example.com", "har-browse")
    har_item = next(i for i in ver.items if i.file.endswith(".har"))
    assert har_item.size <= 4000                        # stored within the limit
    assert harmod._load(ver.path / har_item.file) is not None   # still a loadable HAR


def test_cli_capture_cdp_attaches_instead_of_launching(cfg, db, site, monkeypatch):
    """`wstg capture --cdp URL` drives the attach path, passing the CDP URL through, and the
    HAR it records lands as a har-browse version like the launch path."""
    from wstg import cli
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    seen = {}

    def fake_cdp(url, har_path, state_path, *, headless=False, on_request, wait=None,
                proxy="", cdp_url):
        seen["cdp_url"] = cdp_url
        on_request(url)
        har_path.write_text(json.dumps(_har([
            {"request": {"method": "GET", "url": url, "headers": []}, "response": {"headers": []}}])))

    monkeypatch.setattr(cap, "_drive_cdp", fake_cdp)
    rc = cli.main(["capture", "www.example.com", "--role", "user", "--cdp", "http://127.0.0.1:9222"])
    assert rc == 0
    assert seen["cdp_url"] == "http://127.0.0.1:9222"
    assert evmod.Store(cfg, db).load("www.example.com", "har-browse") is not None


# ---- launch-and-attach: the tool opens an ordinary Chrome itself, then attaches ------

def test_find_chrome_picks_a_binary_or_explains(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/" + n if n == "google-chrome" else None)
    assert cap.find_chrome() == "/usr/bin/google-chrome"
    monkeypatch.setattr(shutil, "which", lambda n: None)
    with pytest.raises(cap.CaptureError, match="no Chrome"):
        cap.find_chrome()
    with pytest.raises(cap.CaptureError, match="WSTG_CHROME"):
        cap.find_chrome("/no/such/chrome")


def test_wait_devtools_port_reads_the_chosen_port(tmp_path):
    active = tmp_path / "DevToolsActivePort"
    active.write_text("45123\n/devtools/browser/abc\n")

    class Proc:
        def poll(self):
            return None
    assert cap._wait_devtools_port(active, Proc(), timeout=1) == 45123


def test_wait_devtools_port_fails_if_chrome_exits(tmp_path):
    class Proc:
        returncode = 3

        def poll(self):
            return 3
    with pytest.raises(cap.CaptureError, match="exited before"):
        cap._wait_devtools_port(tmp_path / "none", Proc(), timeout=1)


def test_chrome_exit_quotes_what_chrome_said(tmp_path):
    log = tmp_path / "wstg-chrome.log"
    log.write_text("[1:1:ERROR:ozone_platform_x11.cc] Missing X server or $DISPLAY\n"
                   "[1:1:ERROR:env.cc] The platform failed to initialize.  Exiting.\n")

    class Proc:
        returncode = 1

        def poll(self):
            return 1
    with pytest.raises(cap.CaptureError) as e:
        cap._wait_devtools_port(tmp_path / "none", Proc(), timeout=1, log=log)
    msg = str(e.value)
    assert "exit code 1" in msg and "WSTG_CAPTURE_DISPLAY" in msg and "Missing X server" in msg


def test_a_profile_held_by_a_running_chrome_is_refused(tmp_path, monkeypatch):
    import socket
    prof = tmp_path / "prof"
    prof.mkdir()
    assert cap.profile_in_use(prof) is None
    os.symlink(f"{socket.gethostname()}-{os.getpid()}", prof / "SingletonLock")     # a live pid
    assert cap.profile_in_use(prof) == os.getpid()
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    with pytest.raises(cap.CaptureError, match="still running on this profile"):
        cap._launch_chrome_and_attach("https://www.example.com/", tmp_path / "s.har", tmp_path / "st.json",
                                      on_request=lambda u: None, wait=lambda: None, profile=str(prof))
    (prof / "SingletonLock").unlink()
    os.symlink("otherhost-1", prof / "SingletonLock")                              # another host's lock
    assert cap.profile_in_use(prof) is None


def test_launch_chrome_and_attach_launches_waits_attaches_and_closes(tmp_path, monkeypatch):
    """The driver finds Chrome, launches it with a debug port + persistent profile, waits for
    the DevToolsActivePort, attaches to that port, and terminates the Chrome it started."""
    import subprocess
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    profile = tmp_path / "prof"
    launched = {}

    class FakeProc:
        def __init__(self, args):
            launched["args"] = args
            # Chrome writes the port it chose into the profile's DevToolsActivePort file.
            (profile / "DevToolsActivePort").write_text("51777\n/devtools/browser/x\n")
            self._alive = True

        def poll(self):
            return None if self._alive else 0

        def terminate(self):
            self._alive = False
            launched["terminated"] = True

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda args, **kw: FakeProc(args))
    seen = {}

    def fake_cdp(start_url, har_path, state_path, *, headless=False, on_request, wait=None,
                proxy="", cdp_url):
        seen["cdp_url"] = cdp_url
        on_request(start_url)
        har_path.write_text("{}")
    monkeypatch.setattr(cap, "_drive_cdp", fake_cdp)

    cap._launch_chrome_and_attach("https://www.example.com/", tmp_path / "s.har", tmp_path / "st.json",
                                  on_request=lambda u: None, wait=lambda: None, profile=str(profile))
    assert f"--user-data-dir={profile}" in launched["args"]
    assert "--remote-debugging-port=0" in launched["args"]
    assert "--enable-automation" not in launched["args"]       # ordinary browser, no automation flag
    assert seen["cdp_url"] == "http://127.0.0.1:51777"          # attached to the port Chrome chose
    assert launched.get("terminated")                          # we started it, so we close it


def test_profile_for_is_per_target_and_role(cfg, db, site):
    import dataclasses
    c = dataclasses.replace(cfg, chrome_profile="/tmp/wstgprof")
    assert cap.profile_for(c, site, "") == "/tmp/wstgprof/www.example.com"
    assert cap.profile_for(c, site, "admin") == "/tmp/wstgprof/www.example.com-admin"
    # anon and admin get different profiles, so a warm login never bleeds across roles
    assert cap.profile_for(c, site, "anon") != cap.profile_for(c, site, "admin")


def test_launch_or_fallback_uses_builtin_when_no_chrome(tmp_path, monkeypatch):
    """With no Chrome installed, the default driver falls back to the built-in browser so a
    capture still runs rather than failing."""
    def no_chrome(explicit=""):
        raise cap.CaptureError("no Chrome/Chromium found on PATH; install it or set WSTG_CHROME")
    monkeypatch.setattr(cap, "find_chrome", no_chrome)
    used = {}
    monkeypatch.setattr(cap, "_drive", lambda *a, **k: used.setdefault("builtin", True))
    monkeypatch.setattr(cap, "_launch_chrome_and_attach",
                        lambda *a, **k: used.setdefault("launched", True))
    cap._launch_or_fallback("https://www.example.com/", tmp_path / "s.har", tmp_path / "st.json",
                            on_request=lambda u: None, wait=lambda: None)
    assert used == {"builtin": True}


def test_launch_or_fallback_launches_chrome_when_present(tmp_path, monkeypatch):
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    used = {}
    monkeypatch.setattr(cap, "_drive", lambda *a, **k: used.setdefault("builtin", True))
    monkeypatch.setattr(cap, "_launch_chrome_and_attach",
                        lambda *a, **k: used.setdefault("launched", True))
    cap._launch_or_fallback("https://www.example.com/", tmp_path / "s.har", tmp_path / "st.json",
                            on_request=lambda u: None, wait=lambda: None, profile=str(tmp_path / "p"))
    assert used == {"launched": True}


def test_bypass_proxy_for_loopback_keeps_the_debug_port_off_the_proxy(monkeypatch):
    """With http_proxy set, the loopback debug port must be added to no_proxy, or Playwright's
    CDP discovery goes through the proxy and the attach fails (503 / connection refused)."""
    import os
    monkeypatch.setenv("http_proxy", "http://proxy:3128")
    monkeypatch.setenv("no_proxy", "example.com")
    monkeypatch.setenv("NO_PROXY", "example.com")
    cap._bypass_proxy_for_loopback()
    for key in ("no_proxy", "NO_PROXY"):
        parts = os.environ[key].split(",")
        assert "127.0.0.1" in parts and "localhost" in parts and "::1" in parts
        assert "example.com" in parts          # anything already there is kept


def test_warm_up_profile_opens_chrome_without_recording(tmp_path, monkeypatch):
    """Warm-up launches the profile's Chrome and returns when the tester closes it; it records
    nothing (no HAR, no CDP)."""
    import subprocess
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    launched = {}

    class FakeProc:
        def __init__(self, args):
            launched["args"] = args
            self._polls = 0

        def poll(self):          # "closed" after a couple of checks
            self._polls += 1
            return 0 if self._polls > 1 else None

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            launched["terminated"] = True

    monkeypatch.setattr(subprocess, "Popen", lambda args, **kw: FakeProc(args))
    # CLI mode (wait=None): returns when the window closes
    cap.warm_up_profile("/usr/bin/chromium", str(tmp_path / "prof"), "https://www.example.com/")
    assert f"--user-data-dir={tmp_path / 'prof'}" in launched["args"]
    assert "https://www.example.com/" in launched["args"]
    assert "--remote-debugging-port=0" not in launched["args"]    # no debug port, no CDP, no recording
    assert cap.profile_warmed(str(tmp_path / "prof")) and (tmp_path / "prof" / cap.CHROME_LOG).is_file()


def test_warm_up_ended_by_stop_closes_the_window_and_says_so(tmp_path, monkeypatch):
    import subprocess
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    state = {}

    class OpenProc:                      # the tester never closes the window
        def poll(self):
            return 0 if state.get("terminated") else None

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            state["terminated"] = True

    monkeypatch.setattr(subprocess, "Popen", lambda args, **kw: OpenProc())
    prof = tmp_path / "prof"
    assert cap.warm_up_profile("/usr/bin/chromium", str(prof), "https://www.example.com/", wait=lambda: None) is False
    assert state["terminated"] and not cap.profile_warmed(str(prof))


def test_warm_up_done_ends_a_chrome_left_in_the_background_and_goes_on(tmp_path, monkeypatch):
    """A Chrome signed in to Google can outlive its last window: "proceed" ends it, marks the
    profile warmed and returns True so the recording starts."""
    import subprocess
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    state = {}

    class Background:
        def poll(self):
            return 0 if state.get("terminated") else None

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            state["terminated"] = True

    monkeypatch.setattr(subprocess, "Popen", lambda args, **kw: Background())
    prof = tmp_path / "prof"
    assert cap.warm_up_profile("/usr/bin/chromium", str(prof), "https://www.example.com/",
                               wait=lambda: "proceed") is True
    assert state["terminated"] and cap.profile_warmed(str(prof))


def test_cli_stop_during_the_warm_up_records_nothing(cfg, db, site, monkeypatch, tmp_path, capsys):
    from wstg import cli
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    monkeypatch.setattr(cap, "profile_warmed", lambda p: False)
    monkeypatch.setattr(cap, "warm_up_profile", lambda chrome, profile, url, proxy="", wait=None: False)
    recorded = []
    monkeypatch.setattr(cap, "record_session", lambda *a, **k: recorded.append(1) or _record_result())
    stop = tmp_path / "stop"
    stop.write_text("save")
    assert cli.main(["capture", "www.example.com", "--role", "user", "--stop-file", str(stop)]) == 0
    assert not recorded and "nothing was recorded" in capsys.readouterr().out


def test_cli_capture_warm_up_opens_the_role_profile_and_records_nothing(cfg, db, site, monkeypatch):
    from wstg import cli
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    seen = {}
    monkeypatch.setattr(cap, "warm_up_profile",
                        lambda chrome, profile, url, proxy="", wait=None: seen.update(profile=profile, url=url))
    recorded = []
    monkeypatch.setattr(cap, "record_session", lambda *a, **k: recorded.append(1))
    rc = cli.main(["capture", "www.example.com", "--role", "user", "--warm-up"])
    assert rc == 0
    assert seen["profile"].endswith("/www.example.com-user")      # the role's own profile
    assert not recorded                                           # warm-up records nothing


def _record_result():
    return {"evidence": "har-browse", "har_file": "x.har", "har_version": 1, "state_file": None,
            "dom_file": None, "version": 1, "in_scope_hosts": [], "out_of_scope_hosts": []}


def test_profile_warmed_marker_roundtrip(tmp_path):
    p = tmp_path / "prof"
    assert not cap.profile_warmed(str(p))
    cap.mark_warmed(str(p))
    assert cap.profile_warmed(str(p))


def test_cli_capture_auto_warms_a_cold_profile_then_records(cfg, db, site, monkeypatch):
    """One button: a cold profile is warmed first (no recording), a warm one is not, and
    --no-warm-up skips it; the capture records in every case."""
    from wstg import cli
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    monkeypatch.setattr(cap, "find_chrome", lambda explicit="": "/usr/bin/chromium")
    warmed, recorded = [], []
    monkeypatch.setattr(cap, "warm_up_profile",
                        lambda chrome, profile, url, proxy="", wait=None: warmed.append(profile))
    monkeypatch.setattr(cap, "record_session", lambda *a, **k: recorded.append(1) or _record_result())

    monkeypatch.setattr(cap, "profile_warmed", lambda p: False)       # cold -> warm, then record
    cli.main(["capture", "www.example.com", "--role", "user"])
    assert warmed and warmed[0].endswith("/www.example.com-user") and recorded

    warmed.clear(); recorded.clear()
    monkeypatch.setattr(cap, "profile_warmed", lambda p: True)        # warm -> no warm-up
    cli.main(["capture", "www.example.com", "--role", "user"])
    assert not warmed and recorded

    warmed.clear(); recorded.clear()
    cli.main(["capture", "www.example.com", "--role", "user", "--rewarm"])   # warm, but asked again
    assert warmed and recorded

    warmed.clear(); recorded.clear()
    monkeypatch.setattr(cap, "profile_warmed", lambda p: False)       # --no-warm-up -> skip
    cli.main(["capture", "www.example.com", "--role", "user", "--no-warm-up"])
    assert not warmed and recorded


def test_cli_capture_warm_up_passes_the_proxy(tmp_path):
    """The warm-up browser must use the same proxy as the capture, or a proxied target is
    unreachable (ERR_CONNECTION_TIMED_OUT)."""
    import subprocess
    seen = {}

    class FakeProc:
        def __init__(self, args):
            seen["args"] = args

        def wait(self, timeout=None):
            return 0
    import wstg.capture as capmod
    orig_find = capmod.find_chrome
    try:
        capmod.find_chrome = lambda explicit="": "/usr/bin/chromium"
        _orig_popen = subprocess.Popen
        subprocess.Popen = lambda args, **kw: FakeProc(args)
        cap.warm_up_profile("/usr/bin/chromium", str(tmp_path / "prof"),
                            "https://www.example.com/", proxy="http://127.0.0.1:8080")
    finally:
        capmod.find_chrome = orig_find
        subprocess.Popen = _orig_popen
    assert "--proxy-server=http://127.0.0.1:8080" in seen["args"]
    assert cap.profile_warmed(str(tmp_path / "prof"))                 # warm-up marks the profile


def test_dom_recorder_keeps_each_state_of_one_url():
    """Postback screens share one URL: the list that showed a stored value is not replaced by
    the next screen."""
    rec = cap.DomRecorder("https://www.example.com/")
    url = "https://www.example.com/Manager.aspx"
    rec.add(url, "<td>wstg02 in the list</td>")
    rec.add(url, "<td>wstg02 in the list</td>")              # the same state again: kept once
    rec.add(url, "<form>another screen</form>")
    assert rec.snaps == [(url, "<td>wstg02 in the list</td>"), (url, "<form>another screen</form>")]
    assert rec.pages == {url: "<form>another screen</form>"}
