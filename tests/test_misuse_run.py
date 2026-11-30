"""Misuse probe background runner and Tools tab (WSTG-BUSL-07 step 1)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import misuse_run as misuserun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = misuserun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, burst, bot_ua, stop_file):
        seen.append(REAL(cfg, t, base_url, requests, burst, bot_ua, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(misuserun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = misuserun.folder(cfg, web_site)
    argv = misuserun.command(cfg, web_site, "https://www.example.com", [2, 4], 40, True, d / "stop")
    assert "--agree" in argv and "--bot-ua" in argv
    assert "--request" in argv and "2" in argv and "--burst" in argv and "40" in argv
    assert "--bot-ua" not in misuserun.command(cfg, web_site, "https://www.example.com", [1, 4], 30, False, d / "stop")


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "Misuse probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/misuse").get_data(as_text=True)
    assert "har-browse" in page
    assert post(guest_client, "/t/www.example.com/tools/misuse/start",
                agree="1", request="1", burst="10").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/misuse/start", agree="1", request="1", burst="10")
    assert r.status_code == 302 and not sleeper and misuserun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "har-browse" / "latest").mkdir(parents=True)
    monkeypatch.setattr(misuserun, "candidates",
                        lambda *a, **k: [{"n": 1, "path": "GET /dashboard", "params": "params=-"},
                                         {"n": 3, "path": "GET /search", "params": "params=q"}])
    post(admin_client, "/t/www.example.com/tools/misuse/start", request="1", burst="10")   # no agree -> refused
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/misuse/start", agree="1", request="2", burst="10")  # bad request
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/misuse/start", agree="1", burst="5")  # none ticked
    assert not sleeper
    r = admin_client.post("/t/www.example.com/tools/misuse/start", data={"csrf": csrf_of(admin_client), "agree": "1",
                          "request": ["1", "3"], "burst": "25", "bot_ua": "1"})
    assert r.status_code == 302
    try:
        assert sleeper[0].count("--request") == 2
        assert "2 requests" in misuserun.status(cfg, web_site)["label"]
        assert "--burst" in sleeper[0] and "25" in sleeper[0] and "--bot-ua" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/misuse").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/misuse/stop", how="stop")
        assert misuserun.status(cfg, web_site)["stop_request"]
    finally:
        misuserun.kill(cfg, web_site)


def test_add_finished_to_misuse_defense_tests(admin_client, cfg, db, web_site):
    d = misuserun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "request #1 x25", "started_ts": time.time()}))
    (d / "misuse.log").write_text("# started\n# verdict: SUSPECTED-no-active-defence - 25 rapid requests\n")
    assert misuserun.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/misuse/add", caption="misuse 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "misuse-defense-tests")
    assert v and "application-misuse probe" in (v.path / v.items[0].file).read_text()
    assert misuserun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = misuserun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "x", "started_ts": time.time()}))
    (d / "misuse.log").write_text("# started\n# verdict: active-defence-observed\n")
    assert misuserun.status(cfg, web_site)["finished"]
    with pytest.raises(misuserun.MisuseRunError, match="not saved"):
        misuserun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], burst=10,
                        bot_ua=False, actor="a")
    misuserun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], burst=10,
                    bot_ua=False, actor="a", discard=True)
    misuserun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    misuserun.start(paced, web_site, base_url="https://www.example.com", requests=[1], burst=10,
                    bot_ua=False, actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_misuse_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/misuse-defense-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/misuse" in page
