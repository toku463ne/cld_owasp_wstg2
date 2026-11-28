"""Integrity probe background runner and Tools tab (WSTG-BUSL-03 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import busl3_run as busl3run


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = busl3run.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, stop_file):
        seen.append(REAL(cfg, t, base_url, requests, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(busl3run, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = busl3run.folder(cfg, web_site)
    argv = busl3run.command(cfg, web_site, "https://www.example.com", [], d / "stop")
    assert "--agree" in argv and "--all" in argv


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "Integrity probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/busl3").get_data(as_text=True)
    assert "har-browse" in page
    assert post(guest_client, "/t/www.example.com/tools/busl3/start", agree="1").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/busl3/start", agree="1")
    assert r.status_code == 302 and not sleeper and busl3run.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "har-browse" / "latest").mkdir(parents=True)
    monkeypatch.setattr(busl3run, "candidates",
                        lambda *a, **k: [{"n": 1, "method": "GET", "path": "GET /api/me",
                                          "tokens": "auth:Authorization[jwt]"}])
    post(admin_client, "/t/www.example.com/tools/busl3/start")      # no agree -> refused
    assert not sleeper
    r = post(admin_client, "/t/www.example.com/tools/busl3/start", agree="1")
    assert r.status_code == 302
    try:
        assert "--agree" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/busl3").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/busl3/stop", how="stop")
        assert busl3run.status(cfg, web_site)["stop_request"]
    finally:
        busl3run.kill(cfg, web_site)


def test_add_finished_to_integrity_check_tests(admin_client, cfg, db, web_site):
    d = busl3run.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all requests", "started_ts": time.time()}))
    (d / "busl3.log").write_text("# started\n[1/1] #1 GET /api/me\n    alg=none: SUSPECTED-accepted [200]\n")
    assert busl3run.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/busl3/add", caption="integrity 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "integrity-check-tests")
    assert v and "integrity-check tampering probe" in (v.path / v.items[0].file).read_text()
    assert busl3run.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = busl3run.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "1", "started_ts": time.time()}))
    (d / "busl3.log").write_text("# started\n[1/1] #1 GET /api/me\n    signature stripped: rejected [401]\n")
    assert busl3run.status(cfg, web_site)["finished"]
    with pytest.raises(busl3run.Busl3RunError, match="not saved"):
        busl3run.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a")
    busl3run.start(cfg, web_site, base_url="https://www.example.com", requests=[], actor="a", discard=True)
    busl3run.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    busl3run.start(paced, web_site, base_url="https://www.example.com", requests=[], actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_busl3_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/integrity-check-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/busl3" in page
