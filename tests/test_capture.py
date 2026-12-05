"""Browser HAR capture (src/wstg/capture.py), with a fake browser driver.

The driver is replaced so no real Chromium or Playwright is needed: tests cover
the scope checks, that the recorded HAR and storage state land as a new
har-browse version, and that out-of-scope hosts are reported.
"""
import json
from datetime import date, timedelta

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
    # a binary response is kept base64 (encoding the analysis decodes)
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
    assert entries[1]["response"]["content"]["encoding"] == "base64"   # binary kept base64
    assert entries[2]["response"]["redirectURL"] == "https://www.example.com/new"


def test_har_builder_writes_nothing_when_no_traffic(tmp_path):
    har = tmp_path / "s.har"
    assert cap.HarBuilder().write(har) is False
    assert not har.exists()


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
