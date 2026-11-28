"""Host header probe background runner and Tools tab (WSTG-INPV-17 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import hostinj_run as hostrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = hostrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, paths, requests, stop_file, *, cache=False):
        seen.append(REAL(cfg, t, base_url, paths, requests, stop_file, cache=cache))
        return ["sleep", "30"]
    monkeypatch.setattr(hostrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_candidates_include_seed_paths(cfg, web_site):
    cands = hostrun.candidates(cfg, web_site, "https://www.example.com", [])
    paths = [c["path"] for c in cands]
    assert "/" in paths and any("reset" in p for p in paths)


def test_command_builds(cfg, web_site):
    d = hostrun.folder(cfg, web_site)
    argv = hostrun.command(cfg, web_site, "https://www.example.com", ["/reset"], [], d / "stop")
    assert "--agree" in argv and "--all" in argv and "--path" in argv and "--agree-cache" not in argv
    argv2 = hostrun.command(cfg, web_site, "https://www.example.com", [], [], d / "stop", cache=True)
    assert "--agree-cache" in argv2


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "Host header probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/host").get_data(as_text=True)
    assert "forged host marker" in page or "forged Host" in page
    assert "Probe (all paths)" not in guest_client.get("/t/www.example.com/tools/host").get_data(as_text=True)
    assert post(guest_client, "/t/www.example.com/tools/host/start", agree="1").status_code == 403


def test_web_start_requires_agreement_then_runs(admin_client, cfg, web_site, sleeper):
    post(admin_client, "/t/www.example.com/tools/host/start", paths="/reset")
    assert hostrun.status(cfg, web_site) is None and not sleeper
    r = post(admin_client, "/t/www.example.com/tools/host/start", paths="/reset", agree="1", cache="1")
    assert r.status_code == 302
    try:
        assert "--agree" in sleeper[0] and "--agree-cache" in sleeper[0] and "--path" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/host").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/host/stop", how="stop")
        assert hostrun.status(cfg, web_site)["stop_request"]
    finally:
        hostrun.kill(cfg, web_site)


def test_add_finished_to_host_header_tests(admin_client, cfg, db, web_site):
    d = hostrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all paths",
                                              "started": "2026-01-01T00:00:00Z", "started_ts": time.time()}))
    (d / "host.log").write_text("# started\n[1/1] #1 GET /reset\n    => SUSPECTED-host-injection: ...\n")
    st = hostrun.status(cfg, web_site)
    assert st["finished"] and not st["added"]
    r = post(admin_client, "/t/www.example.com/tools/host/add", caption="host 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "host-header-tests")
    assert v and "Host header injection probe" in (v.path / v.items[0].file).read_text()
    assert hostrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = hostrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "1", "started_ts": time.time()}))
    (d / "host.log").write_text("# started\n[1/1] #1 GET /\n    => clean\n")
    assert hostrun.status(cfg, web_site)["finished"]
    with pytest.raises(hostrun.HostRunError, match="not saved"):
        hostrun.start(cfg, web_site, base_url="https://www.example.com", paths=["/reset"], requests=[], actor="a")
    hostrun.start(cfg, web_site, base_url="https://www.example.com", paths=["/reset"], requests=[], actor="a",
                  discard=True)
    hostrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    hostrun.start(paced, web_site, base_url="https://www.example.com", paths=[], requests=[], actor="a",
                  popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_host_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/host-header-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/host" in page
