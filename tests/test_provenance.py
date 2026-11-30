"""Which evidence versions a Tools-tab probe read (provenance.py), and the stale display."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import cors_run as corsrun
from wstg import evidence as evmod
from wstg import provenance
from wstg import targets as tm

HAR = b'{"log": {"entries": []}}'


@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


def test_from_argv_reads_version_folders_under_the_evidence_root(cfg, db, site, tmp_path):
    store = evmod.Store(cfg, db)
    v = store.add_file(site, "har-browse", HAR, "user-20260101-1200.har", "", "test")
    latest = tm.evidence_dir(cfg, site) / "har-browse" / "latest"
    argv = ["wstg-cors", "--base", "https://www.example.com/", "--har", str(latest),
            "--katana", str(v.path / "items"), "--stop-file", str(tmp_path / "stop"), "/etc/passwd"]
    assert provenance.from_argv(cfg, argv) == {"har-browse": {"owner": site.name, "version": 1}}
    # a folder that is not a version (latest not yet resolved to a vNNNN, temp) is left out
    assert provenance.from_argv(cfg, [str(tm.evidence_dir(cfg, site) / "har-browse")]) == {}


def test_outdated_and_outdated_results(cfg, db, site):
    from wstg import catalog as catmod
    store = evmod.Store(cfg, db)
    cat = catmod.load()
    store.add_file(site, "har-browse", HAR, "user-20260101-1200.har", "", "test")
    used = {"har-browse": {"owner": site.name, "version": 1}}
    store.add_text(site, "cors-tests", "result 1\n", "CORS probe: run 1", "test", inputs=used)
    assert store.load(site.name, "cors-tests").items[0].inputs == used          # kept on the item
    assert provenance.outdated(store, used) == [] and provenance.outdated_results(store, cat, site) == []
    store.add_file(site, "har-browse", HAR, "user-20260102-1200.har", "", "test")
    assert provenance.outdated(store, used) == [{"id": "har-browse", "owner": site.name, "used": 1, "now": 2}]
    assert provenance.outdated_results(store, cat, site) == [
        {"evidence": "cors-tests", "caption": "CORS probe: run 1",
         "outdated": [{"id": "har-browse", "owner": site.name, "used": 1, "now": 2}]}]
    # an edit of another item keeps the recorded inputs (a new version copies the items)
    store.add_text(site, "cors-tests", "note\n", "tester note", "test")
    assert store.load(site.name, "cors-tests").items[0].inputs == used
    assert provenance.outdated_results(store, cat, site)[0]["caption"] == "CORS probe: run 1"
    # a newer probe result from the newest capture supersedes the older one
    store.add_text(site, "cors-tests", "result 2\n", "CORS probe: run 2", "test",
                   inputs={"har-browse": {"owner": site.name, "version": 2}})
    assert provenance.outdated_results(store, cat, site) == []


def test_start_records_the_inputs_in_its_state(cfg, db, site):
    store = evmod.Store(cfg, db)
    store.add_file(site, "har-browse", HAR, "user-20260101-1200.har", "", "test")

    class FakePopen:
        pid = 0

        def __init__(self, argv, **kw):
            pass
    corsrun.start(cfg, site, base_url="https://www.example.com", actor="a", popen=FakePopen)
    st = corsrun.status(cfg, site)
    assert st["inputs"]["har-browse"] == {"owner": site.name, "version": 1}


def _finished_cors(cfg, site, inputs):
    d = corsrun.folder(cfg, site)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "all inputs", "started_ts": time.time(),
                                              "inputs": inputs}))
    (d / "cors.log").write_text("# started\n  /api: ok\n")


def test_web_shows_results_made_from_an_older_capture(admin_client, cfg, db, site):
    store = evmod.Store(cfg, db)
    store.add_file(site, "har-browse", HAR, "user-20260101-1200.har", "", "test")
    _finished_cors(cfg, site, {"har-browse": {"owner": site.name, "version": 1}})
    page = admin_client.get("/t/www.example.com/tools/cors").get_data(as_text=True)
    assert "read an older input" not in page
    r = admin_client.post("/t/www.example.com/tools/cors/add", data={"csrf": csrf_of(admin_client), "caption": "c1"})
    assert r.status_code == 302
    assert store.load(site.name, "cors-tests").items[0].inputs == {"har-browse": {"owner": site.name, "version": 1}}
    ev_page = admin_client.get("/t/www.example.com/evidence/cors-tests").get_data(as_text=True)
    assert "made from har-browse v1" in ev_page and "(now v" not in ev_page
    store.add_file(site, "har-browse", HAR, "user-20260102-1200.har", "", "test")     # a new capture
    page = admin_client.get("/t/www.example.com/tools/cors").get_data(as_text=True)
    assert "The last run read an older input" in page and "v1 (now v2)" in page
    ev_page = admin_client.get("/t/www.example.com/evidence/cors-tests").get_data(as_text=True)
    assert "run the probe again" in ev_page and "v1 (now v2)" in ev_page
    # cors-tests is now an Active probe (auto, level active), so it lives on the Automatic
    # tab, not the Manual tab; the stale result shows under the Automatic tab's Tools-tab
    # probe-results section.
    assert "cors-tests" not in admin_client.get("/t/www.example.com/manual").get_data(as_text=True)
    auto = admin_client.get("/t/www.example.com/auto").get_data(as_text=True)
    assert "Tools-tab probe results made from an older input" in auto and "cors-tests" in auto
    cap = admin_client.get("/t/www.example.com/tools/capture").get_data(as_text=True)
    assert "1 Tools-tab probe result(s) were made from an older capture" in cap
