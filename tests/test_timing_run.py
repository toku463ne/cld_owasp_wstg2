"""Race probe background runner and Tools tab (WSTG-BUSL-04 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import timing_run as timingrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = timingrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, requests, count, stop_file):
        seen.append(REAL(cfg, t, base_url, requests, count, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(timingrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = timingrun.folder(cfg, web_site)
    argv = timingrun.command(cfg, web_site, "https://www.example.com", [2, 5], 12, d / "stop")
    assert "race" in argv and "--agree" in argv
    assert argv.count("--request") == 2 and "2" in argv and "5" in argv
    assert "--count" in argv and "12" in argv


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "Race probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/timing").get_data(as_text=True)
    assert "har-browse" in page
    assert post(guest_client, "/t/www.example.com/tools/timing/start",
                agree="1", request="1", count="5").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/timing/start", agree="1", request="1", count="5")
    assert r.status_code == 302 and not sleeper and timingrun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "har-browse" / "latest").mkdir(parents=True)
    monkeypatch.setattr(timingrun, "candidates",
                        lambda *a, **k: [{"n": 1, "path": "POST /coupon/redeem", "params": "params=code"},
                                         {"n": 3, "path": "POST /cart/pay", "params": "params=id"}])
    post(admin_client, "/t/www.example.com/tools/timing/start", request="1", count="5")   # no agree -> refused
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/timing/start", agree="1", request="2", count="5")  # not listed
    assert not sleeper
    post(admin_client, "/t/www.example.com/tools/timing/start", agree="1", count="5")  # none ticked
    assert not sleeper
    data = {"csrf": csrf_of(admin_client), "agree": "1", "request": ["1", "3"], "count": "8"}
    r = admin_client.post("/t/www.example.com/tools/timing/start", data=data)
    assert r.status_code == 302
    try:
        assert "--count" in sleeper[0] and "8" in sleeper[0]
        assert sleeper[0].count("--request") == 2
        assert "2 requests" in timingrun.status(cfg, web_site)["label"]
        page = admin_client.get("/t/www.example.com/tools/timing").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/timing/stop", how="stop")
        assert timingrun.status(cfg, web_site)["stop_request"]
    finally:
        timingrun.kill(cfg, web_site)


def test_add_finished_to_process_timing_tests(admin_client, cfg, db, web_site):
    d = timingrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "request #1 x8", "started_ts": time.time()}))
    (d / "timing.log").write_text("# started\n# verdict: SUSPECTED-double-apply - 3 of 8 succeeded\n")
    assert timingrun.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/timing/add", caption="race 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "process-timing-tests")
    assert v and "race probe" in (v.path / v.items[0].file).read_text()
    assert timingrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = timingrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "x", "started_ts": time.time()}))
    (d / "timing.log").write_text("# started\n# verdict: single-success\n")
    assert timingrun.status(cfg, web_site)["finished"]
    with pytest.raises(timingrun.TimingRunError, match="not saved"):
        timingrun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], count=5, actor="a")
    timingrun.start(cfg, web_site, base_url="https://www.example.com", requests=[1], count=5, actor="a", discard=True)
    timingrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    timingrun.start(paced, web_site, base_url="https://www.example.com", requests=[1], count=5,
                    actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_race_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/process-timing-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/timing" in page
