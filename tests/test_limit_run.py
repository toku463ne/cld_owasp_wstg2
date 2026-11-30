"""Usage-limit probe background runner and Tools tab (WSTG-BUSL-05 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import limit_run as limitrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = limitrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, repeat, reset_session, stop_file):
        seen.append(REAL(cfg, t, base_url, requests, repeat, reset_session, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(limitrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = limitrun.folder(cfg, web_site)
    argv = limitrun.command(cfg, web_site, "https://www.example.com", [3, 4], 10, True, d / "stop")
    assert "--agree" in argv and "--reset-session" in argv
    assert "--request" in argv and "3" in argv and "--repeat" in argv and "10" in argv
    argv2 = limitrun.command(cfg, web_site, "https://www.example.com", [1, 4], 5, False, d / "stop")
    assert "--reset-session" not in argv2


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "Usage-limit probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/limit").get_data(as_text=True)
    assert "har-browse" in page
    assert post(guest_client, "/t/www.example.com/tools/limit/start",
                agree="1", request="1", repeat="5").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/limit/start", agree="1", request="1", repeat="5")
    assert r.status_code == 302 and not sleeper and limitrun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "har-browse" / "latest").mkdir(parents=True)
    monkeypatch.setattr(limitrun, "candidates",
                        lambda *a, **k: [{"n": 1, "path": "POST /vote", "params": "params=poll"},
                                         {"n": 3, "path": "POST /redeem", "params": "params=code"}])
    post(admin_client, "/t/www.example.com/tools/limit/start", request="1", repeat="5")   # no agree -> refused
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/limit/start", agree="1", request="2", repeat="5")  # bad request
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/limit/start", agree="1", repeat="5")  # none ticked
    assert not sleeper
    r = admin_client.post("/t/www.example.com/tools/limit/start", data={"csrf": csrf_of(admin_client), "agree": "1",
                          "request": ["1", "3"], "repeat": "7", "reset": "1"})
    assert r.status_code == 302
    try:
        assert sleeper[0].count("--request") == 2
        assert "2 requests" in limitrun.status(cfg, web_site)["label"]
        assert "--repeat" in sleeper[0] and "7" in sleeper[0] and "--reset-session" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/limit").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/limit/stop", how="stop")
        assert limitrun.status(cfg, web_site)["stop_request"]
    finally:
        limitrun.kill(cfg, web_site)


def test_add_finished_to_function_limit_tests(admin_client, cfg, db, web_site):
    d = limitrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "request #1 x7", "started_ts": time.time()}))
    (d / "limit.log").write_text("# started\n# verdict: SUSPECTED-no-limit - all 7 uses returned the same response\n")
    assert limitrun.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/limit/add", caption="limit 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "function-limit-tests")
    assert v and "usage-limit probe" in (v.path / v.items[0].file).read_text()
    assert limitrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = limitrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "x", "started_ts": time.time()}))
    (d / "limit.log").write_text("# started\n# verdict: limit-observed\n")
    assert limitrun.status(cfg, web_site)["finished"]
    with pytest.raises(limitrun.LimitRunError, match="not saved"):
        limitrun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], repeat=5,
                       reset_session=False, actor="a")
    limitrun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], repeat=5,
                   reset_session=False, actor="a", discard=True)
    limitrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    limitrun.start(paced, web_site, base_url="https://www.example.com", requests=[1], repeat=5,
                   reset_session=False, actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_limit_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/function-limit-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/limit" in page
