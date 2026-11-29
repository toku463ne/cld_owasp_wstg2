"""Cloud storage probe background runner and Tools tab (WSTG-CONF-11 step 4)."""
from __future__ import annotations

import json
import time
from datetime import date, timedelta

import pytest

from conftest import csrf_of
from wstg import evidence as evmod
from wstg import targets as tm
from wstg import cloud_run as cloudrun

URLS = "https://example-assets.s3.amazonaws.com/a.js\nhttps://other-bucket.s3.amazonaws.com/b.js\n"


@pytest.fixture
def web_site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


@pytest.fixture
def owned(cfg, db, web_site):
    evmod.Store(cfg, db).add_text(web_site, "cloud-storage-ownership",
                                  "Owner (2026-11-29): https://example-assets.s3.amazonaws.com/ is ours\n", "answer", "test")
    return web_site


REAL = cloudrun.command


@pytest.fixture
def sleeper(monkeypatch):
    seen = []

    def command(cfg, urls_file, allow, stop_file):
        seen.append(REAL(cfg, urls_file, allow, stop_file))
        return ["sleep", "30"]
    monkeypatch.setattr(cloudrun, "command", command)
    return seen


def post(client, path, **data):
    data["csrf"] = csrf_of(client)
    return client.post(path, data=data)


def test_allowed_hosts_from_ownership(cfg, db, owned):
    allow = cloudrun.allowed_hosts(evmod.Store(cfg, db), tm.get_scope(db, owned), owned)
    assert "example-assets.s3.amazonaws.com" in allow and "www.example.com" in allow
    p = cloudrun.plan(URLS, allow)
    assert p["ok"] == ["s3:example-assets (example-assets.s3.amazonaws.com)"] and len(p["refused"]) == 1


def test_web_page_and_guards(admin_client, guest_client, owned):
    assert "Cloud storage probe" in admin_client.get("/t/www.example.com/tools").get_data(as_text=True)
    page = admin_client.get("/t/www.example.com/tools/cloud").get_data(as_text=True)
    assert "example-assets.s3.amazonaws.com" in page            # prefilled from the ownership answer
    assert post(guest_client, "/t/www.example.com/tools/cloud/start", urls=URLS).status_code == 403
    assert post(guest_client, "/t/www.example.com/tools/cloud/check", urls=URLS).status_code == 403


def test_check_shows_plan(admin_client, owned):
    page = post(admin_client, "/t/www.example.com/tools/cloud/check", urls=URLS).get_data(as_text=True)
    assert "Skipped, host not confirmed" in page and "s3:other-bucket" in page


def test_start_refuses_unconfirmed(admin_client, cfg, web_site, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/cloud/start", urls=URLS)     # no ownership recorded
    assert "no bucket to probe" in r.get_data(as_text=True) and not sleeper
    assert cloudrun.status(cfg, web_site) is None


def test_web_start_runs(admin_client, cfg, owned, sleeper):
    r = post(admin_client, "/t/www.example.com/tools/cloud/start", urls=URLS)
    assert r.status_code == 302
    try:
        argv = sleeper[0]
        assert "--all" in argv and "example-assets.s3.amazonaws.com" in argv and "--agree" not in argv
        assert "other-bucket.s3.amazonaws.com" not in argv
        page = admin_client.get("/t/www.example.com/tools/cloud").get_data(as_text=True)
        assert "running" in page and ">Stop</button>" in page
        post(admin_client, "/t/www.example.com/tools/cloud/stop", how="stop")
        assert cloudrun.status(cfg, owned)["stop_request"]
    finally:
        cloudrun.kill(cfg, owned)


def test_add_finished_strips_signatures(admin_client, cfg, db, owned):
    d = cloudrun.folder(cfg, owned)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "1 bucket(s)", "started_ts": time.time()}))
    (d / "cloud.log").write_text("# started\n[1/1] s3:example-assets: LISTABLE  <== DANGER\n")
    (d / "urls.txt").write_text("https://example-assets.s3.amazonaws.com/a.js?X-Amz-Signature=SECRETSIG\n")
    r = post(admin_client, "/t/www.example.com/tools/cloud/add", caption="c1")
    assert r.status_code == 302
    v = evmod.Store(cfg, db).load("www.example.com", "cloud-storage-tests")
    text = (v.path / v.items[0].file).read_text()
    assert "LISTABLE" in text and "SECRETSIG" not in text and "a.js" in text
    assert cloudrun.status(cfg, owned)["added"]


def test_start_refuses_unsaved_result(cfg, owned):
    d = cloudrun.folder(cfg, owned)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps({"pid": 0, "label": "x", "started_ts": time.time()}))
    (d / "cloud.log").write_text("# started\n")
    allow = ["example-assets.s3.amazonaws.com"]
    with pytest.raises(cloudrun.CloudRunError, match="not saved"):
        cloudrun.start(cfg, owned, urls_text=URLS, allow=allow, actor="a")
    cloudrun.start(cfg, owned, urls_text=URLS, allow=allow, actor="a", discard=True)
    cloudrun.kill(cfg, owned)


def test_evidence_links_to_the_tool(admin_client, owned):
    page = admin_client.get("/t/www.example.com/evidence/cloud-storage-tests").get_data(as_text=True)
    assert "/t/www.example.com/tools/cloud" in page
