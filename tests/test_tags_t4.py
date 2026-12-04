"""T4: an Active-probe run reading another tag's recon, and run conditions per tag."""

import os
import sys

import pytest
from conftest import csrf_of

from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import runner as rmod
from wstg import tags as tagmod
from wstg import targets as tm

PY = sys.executable


def ev(eid, argv, level="light", passive=True, **kw):
    return catmod.Evidence(id=eid, title=eid, target_type="fqdn", kind="auto", level=level, passive=passive,
                           argv=tuple(argv), **kw)


@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="C", valid_from="2000-01-01",
                    valid_until="2099-12-31", actor="test")
    return t


def make(cfg, db, *evs):
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in evs})
    store = evmod.Store(cfg, db)
    return rmod.Runner(cfg, db, cat, store), store


def test_inputs_from_reads_another_tags_recon(cfg, db, site):
    # recon "crawl" + an active probe "probe" that echoes the crawl it reads
    r, store = make(cfg, db,
                    ev("crawl", [PY, "-c", "print('crawl')"]),
                    ev("probe", [PY, "-c",
                                 "import sys; print('probe on ' + open(sys.argv[1] + '/stdout.txt').read().strip())",
                                 "{ev:crawl}"], level="active", passive=True, inputs=("crawl",), load_note="n"))
    tagmod.create(db, site, "cf-off", "test")
    tagmod.create(db, site, "cf-on", "test")

    # cf-off: collect the recon, with a distinctive content
    store.select_tag(site, "cf-off", "test")
    tmp = store.begin(site, "crawl"); (tmp / "stdout.txt").write_text("OFF-URLS")
    store.commit(site, "crawl", tmp, source="auto", actor="t", summary="s",
                 items=[evmod.Item("text", "stdout.txt", "", 0)])

    # cf-on: the recon finds nothing under the CDN (not collected). Run the probe reading cf-off's recon.
    store.select_tag(site, "cf-on", "test")
    assert store.tag_latest_dir(site, "crawl", "cf-off").name == "v0001"
    assert store.tag_latest_dir(site, "crawl", "cf-on") is None
    job = rmod.enqueue(db, r.cat, site, "active", "test", agreed=True, inputs_from="cf-off")
    assert db.one("SELECT inputs_from FROM jobs WHERE id = ?", (job,))["inputs_from"] == "cf-off"
    assert r.claim() == job
    r.run_job(job)
    v = store.load(site.name, "probe")                       # stored under the selected tag cf-on
    assert (v.path / "stdout.txt").read_text().strip() == "probe on OFF-URLS"
    assert v.meta["inputs_from"] == "cf-off" and v.meta["inputs"]["crawl"]["version"] == 1
    assert store.history(site, "probe")[0]["tags"] == ["cf-on"]


def test_inputs_from_requires_an_existing_tag_and_the_active_run(cfg, db, site):
    r, store = make(cfg, db, ev("probe", [PY, "-c", "print(1)"], level="active", passive=False, load_note="n"),
                    ev("dns", [PY, "-c", "print(1)"]))
    tagmod.create(db, site, "cf-off", "test")
    with pytest.raises(rmod.RunError, match="no tag 'nope'"):
        rmod.enqueue(db, r.cat, site, "active", "test", agreed=True, inputs_from="nope")
    with pytest.raises(rmod.RunError, match="for the Active probes run"):
        rmod.enqueue(db, r.cat, site, "light", "test", inputs_from="cf-off")


def test_conditions_per_tag(db, site):
    tagmod.create(db, site, "cf-on", "test")
    tagmod.set_conditions(db, site, "cf-on", "source 203.0.113.9; proxy on; origin-direct 203.0.113.10", "test")
    assert tagmod.get(db, site, "cf-on")["conditions"].startswith("source 203.0.113.9")
    assert tagmod.list_all(db, site)[0]["conditions"].startswith("source")
    with pytest.raises(tagmod.TagError, match="longer than"):
        tagmod.set_conditions(db, site, "cf-on", "x" * 5000, "test")
    with pytest.raises(tagmod.TagError, match="no tag"):
        tagmod.set_conditions(db, site, "nope", "x", "test")


def test_web_inputs_from_and_conditions(admin_client, guest_client, db, cfg, site):
    store = evmod.Store(cfg, db)
    token = csrf_of(admin_client)
    admin_client.post("/t/www.example.com/tags", data={"csrf": token, "tag": "cf-off", "select": "1"})
    admin_client.post("/t/www.example.com/tags", data={"csrf": token, "tag": "cf-on"})
    # the Active-probes form offers reading another tag's recon
    page = admin_client.get("/t/www.example.com/auto").get_data(as_text=True)
    assert 'name="inputs_from"' in page and "tag cf-on" in page
    # conditions: saved by an admin, refused for a guest
    r = admin_client.post("/t/www.example.com/tags/cf-on/conditions",
                          data={"csrf": token, "conditions": "ran from 203.0.113.9, origin-direct"})
    assert r.status_code == 302 and tagmod.get(db, site, "cf-on")["conditions"].startswith("ran from")
    assert "ran from 203.0.113.9" in admin_client.get("/t/www.example.com/tags").get_data(as_text=True)
    assert guest_client.post("/t/www.example.com/tags/cf-on/conditions",
                             data={"csrf": csrf_of(guest_client), "conditions": "x"}).status_code == 403
