"""DOM-XSS probe background runner and Tools tab (WSTG-CLNT-01/02 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import domxss_run as domrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = domrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, stop_file):
        seen.append(REAL(cfg, t, base_url, requests, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(domrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = domrun.folder(cfg, web_site)
    argv = domrun.command(cfg, web_site, "https://www.example.com", [], d / "stop")
    assert "--agree" in argv and "--all" in argv


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "DOM-XSS probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/domxss").get_data(as_text=True)
    assert "katana-crawl" in page
    assert post(guest_client, "/t/www.example.com/tools/domxss/start", agree="1").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/domxss/start", agree="1")
    assert r.status_code == 302 and not sleeper and domrun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "katana-crawl" / "latest").mkdir(parents=True)
    monkeypatch.setattr(domrun, "candidates",
                        lambda *a, **k: [{"n": 1, "where": "fragment", "url": "https://www.example.com/p"}])
    post(admin_client, "/t/www.example.com/tools/domxss/start")
    assert not sleeper
    r = post(admin_client, "/t/www.example.com/tools/domxss/start", agree="1")
    assert r.status_code == 302
    try:
        assert "--agree" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/domxss").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/domxss/stop", how="stop")
        assert domrun.status(cfg, web_site)["stop_request"]
    finally:
        domrun.kill(cfg, web_site)


def test_add_finished_to_dom_xss_tests(admin_client, cfg, db, web_site):
    d = domrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all targets", "started_ts": time.time()}))
    (d / "domxss.log").write_text("# started\n[1/1] #1 fragment https://www.example.com/p\n    => SUSPECTED-dom-xss: ...\n")
    assert domrun.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/domxss/add", caption="dom 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "dom-xss-tests")
    assert v and "DOM-XSS probe" in (v.path / v.items[0].file).read_text()
    assert domrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = domrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "1", "started_ts": time.time()}))
    (d / "domxss.log").write_text("# started\n[1/1] #1 fragment url\n    => clean\n")
    assert domrun.status(cfg, web_site)["finished"]
    with pytest.raises(domrun.DomxssRunError, match="not saved"):
        domrun.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a")
    domrun.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a", discard=True)
    domrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    domrun.start(paced, web_site, base_url="https://www.example.com", requests=[], actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_domxss_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/dom-xss-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/domxss" in page
