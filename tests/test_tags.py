"""Tags: versions carry them, the selected tag decides what "latest" is."""

import os

import pytest
from conftest import csrf_of

from wstg import evidence as evmod
from wstg import tags as tagmod
from wstg import targets as tm


@pytest.fixture
def store(cfg, db):
    return evmod.Store(cfg, db)


@pytest.fixture
def site(db, cfg):
    tm.create(db, cfg, "example.com", "domain")
    return tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")


def link(store, site, eid):
    p = store.folder(site.name, eid) / "latest"
    return os.readlink(p) if p.is_symlink() else None


def test_tag_names(db, site):
    assert tagmod.create(db, site, " CF-Off ", "admin", "before Cloudflare")["name"] == "cf-off"
    with pytest.raises(tagmod.TagError, match="already"):
        tagmod.create(db, site, "cf-off", "admin")
    for bad in ("", "-x", "a b", "x" * 33, "a/b"):
        with pytest.raises(tagmod.TagError, match="not a valid tag name"):
            tagmod.create(db, site, bad, "admin")


def test_selected_tag_decides_latest(store, db, site):
    v1 = store.add_text(site, "har-browse", "before", "n", "admin")
    tagmod.create(db, site, "cf-off", "admin")
    tagmod.create(db, site, "cf-on", "admin")
    # label what exists, then work under cf-off
    assert store.tag_latest(site, "cf-off", "admin") == 1
    store.select_tag(site, "cf-off", "admin")
    assert store.load(site.name, "har-browse").version == v1.version

    # under cf-on nothing is collected: no latest link, not in latest_rows
    store.select_tag(site, "cf-on", "admin")
    assert link(store, site, "har-browse") is None
    assert store.load(site.name, "har-browse") is None
    assert store.latest_rows(site) == {}

    # a new version under cf-on starts empty (not based on the cf-off version) and gets the tag
    v2 = store.add_text(site, "har-browse", "after", "n", "admin")
    assert v2.version == 2 and len(v2.items) == 1 and v2.meta["tag"] == "cf-on"
    assert link(store, site, "har-browse") == "v0002"
    hist = {h["version"]: h["tags"] for h in store.history(site, "har-browse")}
    assert hist == {1: ["cf-off"], 2: ["cf-on"]}

    # back to cf-off: its version is the latest again; collecting again adds a newer cf-off version
    store.select_tag(site, "cf-off", "admin")
    assert link(store, site, "har-browse") == "v0001"
    v3 = store.add_text(site, "har-browse", "before, again", "n", "admin")
    assert len(v3.items) == 2 and link(store, site, "har-browse") == "v0003"
    store.select_tag(site, "cf-on", "admin")
    assert store.load(site.name, "har-browse").version == 2

    # no tag selected: the newest version of all
    store.select_tag(site, "", "admin")
    assert store.load(site.name, "har-browse").version == 3
    assert store.latest_rows(site)["har-browse"]["version"] == 3


def test_tag_and_untag_a_version(store, db, site):
    store.add_text(site, "har-browse", "one", "n", "admin")
    tagmod.create(db, site, "cf-on", "admin")
    store.select_tag(site, "cf-on", "admin")
    assert store.load(site.name, "har-browse") is None
    assert store.tag_version(site, "har-browse", 1, "cf-on", "admin") is True
    assert store.tag_version(site, "har-browse", 1, "cf-on", "admin") is False
    assert store.load(site.name, "har-browse").version == 1
    assert store.untag_version(site, "har-browse", 1, "cf-on", "admin") is True
    assert store.load(site.name, "har-browse") is None
    assert store.load(site.name, "har-browse", 1) is not None           # the version is kept
    with pytest.raises(evmod.EvidenceError, match="no version 9"):
        store.tag_version(site, "har-browse", 9, "cf-on", "admin")
    with pytest.raises(tagmod.TagError, match="no tag"):
        store.tag_version(site, "har-browse", 1, "nope", "admin")
    actions = [r["action"] for r in db.query("SELECT action FROM audit_log WHERE action LIKE 'tag.%' ORDER BY id")]
    assert actions == ["tag.create", "tag.select", "tag.add", "tag.remove"]


def test_tags_are_per_target(store, db, site):
    dom = tm.get(db, "example.com")
    tagmod.create(db, site, "cf-on", "admin")
    with pytest.raises(tagmod.TagError, match="no tag"):
        store.select_tag(dom, "cf-on", "admin")
    assert [g["name"] for g in tagmod.list_all(db, site)] == ["cf-on"] and tagmod.list_all(db, dom) == []


def test_no_switch_while_a_job_is_active(store, db, site):
    tagmod.create(db, site, "cf-on", "admin")
    db.connect().execute("INSERT INTO jobs (target_id, mode, status, created_at, created_by) VALUES (?,?,?,?,?)",
                         (site.id, "light", "queued", "2026-01-01T00:00:00Z", "admin"))
    with pytest.raises(tagmod.TagError, match="still active"):
        store.select_tag(site, "cf-on", "admin")
    assert tagmod.selected(db, site) is None


def test_switch_drops_partial_resume_output(store, db, site):
    store.add_text(site, "har-browse", "one", "n", "admin")
    resume = store.folder(site.name, "har-browse") / ".resume"
    resume.mkdir()
    tagmod.create(db, site, "cf-on", "admin")
    store.select_tag(site, "cf-on", "admin")
    assert not resume.exists()


def test_web_tags(admin_client, guest_client, app, db, cfg, site):
    store = evmod.Store(cfg, db)
    store.add_text(site, "har-browse", "one", "n", "admin")
    token = csrf_of(admin_client)
    r = admin_client.post("/t/www.example.com/tags", data={"csrf": token, "tag": "cf-off", "note": "no CDN",
                                                           "latest": "1", "select": "1"})
    assert r.status_code == 302
    assert tagmod.selected_name(db, site) == "cf-off"
    assert store.history(site, "har-browse")[0]["tags"] == ["cf-off"]
    page = admin_client.get("/t/www.example.com/tags").get_data(as_text=True)
    assert "cf-off" in page and "no CDN" in page
    assert 'id="tag-select"' in admin_client.get("/t/www.example.com/").get_data(as_text=True)

    admin_client.post("/t/www.example.com/tags", data={"csrf": token, "tag": "cf-on"})
    r = admin_client.post("/t/www.example.com/tags/select",
                          data={"csrf": token, "tag": "cf-on", "next": "/t/www.example.com/auto"})
    assert r.headers["Location"].endswith("/t/www.example.com/auto")
    assert tagmod.selected_name(db, site) == "cf-on"
    ev = admin_client.get("/t/www.example.com/evidence/har-browse").get_data(as_text=True)
    assert "not collected" in ev and "cf-off" in ev

    r = admin_client.post("/t/www.example.com/evidence/har-browse/tags",
                          data={"csrf": token, "version": "1", "tag": "cf-on"})
    assert r.status_code == 302 and store.load(site.name, "har-browse").version == 1
    admin_client.post("/t/www.example.com/evidence/har-browse/tags",
                      data={"csrf": token, "version": "1", "tag": "cf-on", "action": "remove"})
    assert store.load(site.name, "har-browse") is None
    r = admin_client.post("/t/www.example.com/tags/cf-on/latest", data={"csrf": token})
    assert r.status_code == 302                                   # nothing is latest under cf-on: 0 tagged
    assert store.load(site.name, "har-browse") is None

    # guests read, never write
    gt = csrf_of(guest_client)
    assert guest_client.get("/t/www.example.com/tags").status_code == 200
    for url, data in (("/t/www.example.com/tags", {"tag": "x"}),
                      ("/t/www.example.com/tags/select", {"tag": "cf-off"}),
                      ("/t/www.example.com/tags/cf-off/latest", {}),
                      ("/t/www.example.com/evidence/har-browse/tags", {"version": "1", "tag": "cf-on"})):
        assert guest_client.post(url, data={"csrf": gt, **data}).status_code == 403
    assert tagmod.selected_name(db, site) == "cf-on"
    # CSRF is checked
    assert admin_client.post("/t/www.example.com/tags/select", data={"tag": "cf-off"}).status_code in (400, 403)


# ---- judgement state per tag (T2) ------------------------------------------


def test_verdicts_reviews_and_comments_are_per_tag(store, db, site):
    tm.set_verdict(db, site, "WSTG-INFO-02", 1, "fail", "admin")
    tm.set_tester_review(db, site, "WSTG-INFO-02", "banner shows the version", "admin")
    tm.set_evidence_comment(db, site, "har-browse", "nothing to attach", True, "admin")
    db.connect().execute(
        "INSERT INTO ai_reviews (target_id, test_id, created_at, created_by, answer, review, results)"
        " VALUES (?,?,?,?,?,?,?)", (site.id, "WSTG-INFO-02", "2026-01-01T00:00:00Z", "admin", "{}", "{}", "[]"))
    store.add_text(site, "har-browse", "one", "n", "admin")
    tagmod.create(db, site, "cf-off", "admin")
    tagmod.create(db, site, "cf-on", "admin")

    # labelling what exists takes the judgements along; a fresh tag starts empty
    store.tag_latest(site, "cf-off", "admin")
    store.select_tag(site, "cf-off", "admin")
    assert tm.verdicts(db, site) == {"WSTG-INFO-02": {1: "fail"}}
    assert tm.test_review(db, site, "WSTG-INFO-02")["review"] == "banner shows the version"
    assert tm.evidence_comments(db, site)["har-browse"]["collected"] is True
    assert db.one("SELECT COUNT(*) AS n FROM ai_reviews WHERE tag_id = ?", (tagmod.selected_id(db, site),))["n"] == 1
    store.tag_latest(site, "cf-off", "admin")                       # again: nothing is copied twice
    assert db.one("SELECT COUNT(*) AS n FROM ai_reviews")["n"] == 2

    store.select_tag(site, "cf-on", "admin")
    assert tm.verdicts(db, site) == {} and tm.evidence_comments(db, site) == {}
    assert tm.test_review(db, site, "WSTG-INFO-02")["review"] == ""
    tm.set_verdict(db, site, "WSTG-INFO-02", 1, "pass", "admin")
    tm.set_status_override(db, site, "WSTG-INFO-02", "pass", "admin")

    store.select_tag(site, "cf-off", "admin")
    assert tm.verdicts(db, site) == {"WSTG-INFO-02": {1: "fail"}}
    assert tm.test_review(db, site, "WSTG-INFO-02")["override"] == ""
    tm.set_verdict(db, site, "WSTG-INFO-02", 1, None, "admin")      # reset under cf-off only
    store.select_tag(site, "cf-on", "admin")
    assert tm.verdicts(db, site) == {"WSTG-INFO-02": {1: "pass"}}
    store.select_tag(site, "", "admin")
    assert tm.verdicts(db, site) == {"WSTG-INFO-02": {1: "fail"}}   # the no-tag state is untouched


def test_ai_folder_follows_the_tag(store, db, cfg, site):
    root = tm.evidence_dir(cfg, site.name)
    (root / "_ai" / "answers").mkdir(parents=True)
    (root / "_ai" / "answers" / "WSTG-INFO-02.json").write_text("{}")
    (root / "_ai" / ".bundle").mkdir()
    tagmod.create(db, site, "cf-off", "admin")
    tagmod.create(db, site, "cf-on", "admin")
    store.tag_latest(site, "cf-off", "admin")                       # copies the saved answers
    store.select_tag(site, "cf-off", "admin")
    assert os.readlink(root / "_ai") == "_ai-tags/cf-off"
    assert (root / "_ai" / "answers" / "WSTG-INFO-02.json").is_file() and not (root / "_ai" / ".bundle").exists()
    (root / "_ai" / "answers" / "WSTG-INFO-03.json").write_text("{}")
    store.select_tag(site, "cf-on", "admin")
    assert os.readlink(root / "_ai") == "_ai-tags/cf-on" and list((root / "_ai").iterdir()) == []
    store.select_tag(site, "", "admin")                             # the folder from before tags
    assert sorted(p.name for p in (root / "_ai" / "answers").iterdir()) == ["WSTG-INFO-02.json"]
    assert (root / "_ai" / ".bundle").is_dir()


def test_findings_record_the_tags_they_were_reproduced_under(store, db, site, admin_client, guest_client):
    from wstg import findings as fm
    tagmod.create(db, site, "cf-off", "admin")
    tagmod.create(db, site, "cf-on", "admin")
    f0 = fm.create(db, site, "WSTG-INFO-02", {"title": "no tag yet", "status": "open"}, "admin")
    store.select_tag(site, "cf-off", "admin")
    f1 = fm.create(db, site, "WSTG-INFO-02", {"title": "Version in banner", "status": "open"}, "admin")
    assert fm.get(db, site, f0)["tags"] == [] and fm.get(db, site, f1)["tags"] == ["cf-off"]
    store.select_tag(site, "cf-on", "admin")
    assert fm.tag_selected(db, site, f1, "ai:admin") is True and fm.tag_selected(db, site, f1, "ai:admin") is False
    assert {f["id"]: f["tags"] for f in fm.list_for(db, site)} == {f0: [], f1: ["cf-off", "cf-on"]}

    token = csrf_of(admin_client)
    url = f"/t/www.example.com/findings/{f1}/tags"
    assert admin_client.post(url, data={"csrf": token, "tag": "cf-on", "action": "remove"}).status_code == 302
    assert fm.get(db, site, f1)["tags"] == ["cf-off"]
    admin_client.post(f"/t/www.example.com/findings/{f0}/tags", data={"csrf": token, "tag": "cf-on"})
    assert fm.get(db, site, f0)["tags"] == ["cf-on"]
    assert guest_client.post(url, data={"csrf": csrf_of(guest_client), "tag": "cf-on"}).status_code == 403
    page = admin_client.get(f"/t/www.example.com/findings/{f1}").get_data(as_text=True)
    assert "Reproduced under" in page
    assert "Reproduced under" in admin_client.get("/t/www.example.com/findings").get_data(as_text=True)


def test_adopt_ai_for_a_target_tagged_before_ai_was_per_tag(store, db, cfg, site):
    root = tm.evidence_dir(cfg, site.name)
    tagmod.create(db, site, "cf-off", "admin")
    store.select_tag(site, "cf-off", "admin")
    # as left by the first tags release: a real, shared _ai folder while a tag is selected
    os.unlink(root / "_ai")
    (root / "_ai" / "answers").mkdir(parents=True)
    (root / "_ai" / "answers" / "WSTG-INFO-02.json").write_text("{}")
    os.rmdir(root / "_ai-tags" / "cf-off")
    assert store.adopt_ai(site) is True and store.adopt_ai(site) is False
    assert os.readlink(root / "_ai") == "_ai-tags/cf-off"
    assert (root / "_ai" / "answers" / "WSTG-INFO-02.json").is_file()
    assert (root / "_ai-tags" / "_none" / "answers" / "WSTG-INFO-02.json").is_file()
