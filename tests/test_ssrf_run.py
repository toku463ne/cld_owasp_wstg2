"""SSRF probe background runner and Tools tab (WSTG-INPV-19 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import ssrf_run as ssrfrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = ssrfrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, stop_file, *, oob="", schemes=False):
        seen.append(REAL(cfg, t, base_url, requests, stop_file, oob=oob, schemes=schemes))
        return ["sleep", "30"]
    monkeypatch.setattr(ssrfrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = ssrfrun.folder(cfg, web_site)
    argv = ssrfrun.command(cfg, web_site, "https://www.example.com", [], d / "stop")
    assert "--agree" in argv and "--all" in argv and "--agree-schemes" not in argv and "--oob" not in argv
    argv2 = ssrfrun.command(cfg, web_site, "https://www.example.com", [], d / "stop",
                            oob="oast.example", schemes=True)
    assert "--agree-schemes" in argv2 and "--oob" in argv2 and "oast.example" in argv2


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "SSRF probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/ssrf").get_data(as_text=True)
    assert "katana-crawl" in page            # with no source it asks to collect first
    assert post(guest_client, "/t/www.example.com/tools/ssrf/start", agree="1").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    # no katana-crawl / har-browse collected -> no candidates -> not started
    r = post(admin_client, "/t/www.example.com/tools/ssrf/start", agree="1")
    assert r.status_code == 302 and not sleeper and ssrfrun.status(cfg, web_site) is None


def test_web_start_runs_with_options(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "katana-crawl" / "latest").mkdir(parents=True)   # so has_src is true
    monkeypatch.setattr(ssrfrun, "candidates",
                        lambda *a, **k: [{"n": 1, "method": "GET", "template": "/fetch", "param": "url"}])
    post(admin_client, "/t/www.example.com/tools/ssrf/start", oob="oast.example")
    assert not sleeper                        # agreement missing
    r = post(admin_client, "/t/www.example.com/tools/ssrf/start", agree="1", schemes="1", oob="oast.example")
    assert r.status_code == 302
    try:
        assert "--agree" in sleeper[0] and "--agree-schemes" in sleeper[0] and "oast.example" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/ssrf").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/ssrf/stop", how="stop")
        assert ssrfrun.status(cfg, web_site)["stop_request"]
    finally:
        ssrfrun.kill(cfg, web_site)


def test_add_finished_to_ssrf_tests(admin_client, cfg, db, web_site):
    d = ssrfrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all inputs", "started_ts": time.time()}))
    (d / "ssrf.log").write_text("# started\n[1/1] #1 GET /fetch (url)\n    => SUSPECTED-ssrf: file ...\n")
    st = ssrfrun.status(cfg, web_site)
    assert st["finished"] and not st["added"]
    r = post(admin_client, "/t/www.example.com/tools/ssrf/add", caption="ssrf 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "ssrf-tests")
    assert v and "SSRF probe" in (v.path / v.items[0].file).read_text()
    assert ssrfrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = ssrfrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "1", "started_ts": time.time()}))
    (d / "ssrf.log").write_text("# started\n[1/1] #1 GET /fetch (url)\n    => clean\n")
    assert ssrfrun.status(cfg, web_site)["finished"]
    with pytest.raises(ssrfrun.SsrfRunError, match="not saved"):
        ssrfrun.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a")
    ssrfrun.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a", discard=True)
    ssrfrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    ssrfrun.start(paced, web_site, base_url="https://www.example.com", requests=[], actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_ssrf_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/ssrf-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/ssrf" in page
