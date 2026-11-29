"""WebSocket probe background runner and Tools tab (WSTG-CLNT-10 step 2)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import ws_run as wsrun


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


REAL = wsrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, t, base_url, stop_file):
        seen.append(REAL(cfg, t, base_url, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(wsrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_command_builds(cfg, web_site):
    d = wsrun.folder(cfg, web_site)
    argv = wsrun.command(cfg, web_site, "https://www.example.com", d / "stop")
    assert "--all" in argv and "--agree" not in argv and str(d / "stop") in argv   # GET only, non-mutating


def test_web_page_and_guards(admin_client, guest_client, cfg, web_site):
    assert "WebSocket probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/ws").get_data(as_text=True)
    assert "site-assets" in page
    assert post(guest_client, "/t/www.example.com/tools/ws/start").status_code == 403


def test_web_start_needs_candidates(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/ws/start")
    assert r.status_code == 302 and not sleeper and wsrun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, web_site, sleeper, monkeypatch):
    (tm.evidence_dir(cfg, web_site) / "site-assets" / "latest").mkdir(parents=True)
    monkeypatch.setattr(wsrun, "candidates", lambda *a, **k: ["wss://www.example.com/live"])
    r = post(admin_client, "/t/www.example.com/tools/ws/start")   # no agreement needed
    assert r.status_code == 302
    try:
        assert "--all" in sleeper[0]
        page = admin_client.get("/t/www.example.com/tools/ws").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/ws/stop", how="stop")
        assert wsrun.status(cfg, web_site)["stop_request"]
    finally:
        wsrun.kill(cfg, web_site)


def test_add_finished_to_websocket_tests(admin_client, cfg, db, web_site):
    d = wsrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all inputs", "started_ts": time.time()}))
    (d / "ws.log").write_text("# started\n  /p?c: injected  (style-attr break=injected)\n")
    assert wsrun.status(cfg, web_site)["finished"]
    r = post(admin_client, "/t/www.example.com/tools/ws/add", caption="cssi 1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "websocket-tests")
    assert v and "WebSocket handshake probe" in (v.path / v.items[0].file).read_text()
    assert wsrun.status(cfg, web_site)["added"]


def test_start_refuses_unsaved_result(cfg, web_site):
    d = wsrun.folder(cfg, web_site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "x", "started_ts": time.time()}))
    (d / "ws.log").write_text("# started\n  /p?c: escaped\n")
    assert wsrun.status(cfg, web_site)["finished"]
    with pytest.raises(wsrun.WsRunError, match="not saved"):
        wsrun.start(cfg, web_site, base_url="https://www.example.com", actor="a")
    wsrun.start(cfg, web_site, base_url="https://www.example.com", actor="a", discard=True)
    wsrun.kill(cfg, web_site)


def test_start_passes_proxy_env(cfg, web_site):
    import dataclasses
    paced = dataclasses.replace(cfg, http_proxy="http://127.0.0.1:3128")
    seen = {}

    class FakePopen:
        def __init__(self, argv, **kw):
            seen["env"] = kw.get("env")
            self.pid = 424242
    wsrun.start(paced, web_site, base_url="https://www.example.com", actor="a", popen=FakePopen)
    assert seen["env"]["http_proxy"] == "http://127.0.0.1:3128"


def test_evidence_links_to_the_ws_tool(admin_client, web_site):
    page = admin_client.get("/t/www.example.com/evidence/websocket-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/ws" in page
