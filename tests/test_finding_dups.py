"""Finding deduplication: delete, duplicate detection and the finding-dups CLI.

A finding with a kind is unique by (kind, subject); a kind-less finding was not checked,
so the same issue proposed again without a kind (e.g. under a different WSTG test) could be
created twice. The model now refuses a kind-less duplicate (test_finding_keys), and these
tests cover cleaning up the duplicates that already exist.
"""

import pytest

from wstg import db as dbmod
from wstg import evidence as evmod
from wstg import findings as fmod
from wstg import tags as tagmod
from wstg import targets as tm


def _raw(db, t, title, kind="", subject="", test="WSTG-INFO-02"):
    """Insert a finding straight into the table, bypassing create()'s duplicate guard, to
    stand in for the legacy data this feature cleans up."""
    now = dbmod.utcnow()
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT INTO findings (target_id, test_id, title, status, created_at, created_by,"
            " updated_at, updated_by, kind, subject) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (t.id, test, title, "open", now, "x", now, "x", kind, subject))
        return cur.lastrowid


def test_delete_removes_finding_and_its_tags(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    store = evmod.Store(cfg, db)
    tagmod.create(db, t, "cf-off", "a")
    store.select_tag(t, "cf-off", "a")
    fid = fmod.create(db, t, "WSTG-INFO-02", {"title": "Banner"}, "a")
    assert fmod.tags_of(db, t)[fid] == ["cf-off"]
    old = fmod.delete(db, t, fid, "a")
    assert old["title"] == "Banner"
    assert fmod.get(db, t, fid) is None
    assert db.one("SELECT 1 FROM finding_tags WHERE finding_id = ?", (fid,)) is None
    with pytest.raises(fmod.FindingError, match="no such finding"):
        fmod.delete(db, t, fid, "a")


def test_duplicate_groups_and_remove(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    # a kinded finding + a kind-less copy with the same title (case/space-insensitive)
    a = _raw(db, t, "Session not reissued", kind="session-fixation", subject="asp.net_sessionid")
    b = _raw(db, t, "session  NOT reissued")
    # two kind-less copies of the same title
    c = _raw(db, t, "Stack trace leaked")
    d = _raw(db, t, "Stack trace leaked")
    # two kinded findings that share a title but are distinct issues (different subjects)
    e = _raw(db, t, "Reflected XSS", kind="reflected-xss", subject="p1 script")
    g = _raw(db, t, "Reflected XSS", kind="reflected-xss", subject="p2 script")
    h = _raw(db, t, "unique one")                     # not duplicated

    groups = fmod.duplicate_groups(db, t)
    assert len(groups) == 3
    assert groups[0][0]["id"] == a                    # kinded sorted first in its group
    assert {f["id"] for f in groups[0]} == {a, b}

    # dry run changes nothing
    res = fmod.remove_duplicates(db, t, "admin", dry_run=True)
    assert {f["id"] for f in res["deleted"]} == {b, d}
    assert {f["id"] for f in res["kept"]} == {a, c}
    assert len(res["manual"]) == 1 and {f["id"] for f in res["manual"][0]} == {e, g}
    assert len(fmod.list_for(db, t)) == 7

    res = fmod.remove_duplicates(db, t, "admin")
    assert {f["id"] for f in res["deleted"]} == {b, d}
    assert {f["id"] for f in fmod.list_for(db, t)} == {a, c, e, g, h}
    # a delete is audited
    assert db.one("SELECT 1 FROM audit_log WHERE action = 'finding.delete'")


def test_remove_merges_tags_onto_keeper(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tagmod.create(db, t, "cf-off", "a")
    tagmod.create(db, t, "cf-on", "a")
    a = _raw(db, t, "Session not reissued", kind="session-fixation", subject="asp.net_sessionid")
    b = _raw(db, t, "Session not reissued")
    fmod.set_tag(db, t, a, "cf-off", True, "a")
    fmod.set_tag(db, t, b, "cf-on", True, "a")       # only the copy records cf-on
    fmod.remove_duplicates(db, t, "admin")
    assert fmod.get(db, t, b) is None
    assert set(fmod.tags_of(db, t)[a]) == {"cf-off", "cf-on"}   # not lost with the copy


def test_cli_finding_dups(db, cfg, monkeypatch, capsys):
    from wstg import cli
    monkeypatch.setattr(cli, "_cfg", lambda: cfg)
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    a = _raw(db, t, "Session not reissued", kind="session-fixation", subject="asp.net_sessionid")
    b = _raw(db, t, "Session not reissued")

    assert cli.main(["finding-dups", "www.example.com"]) == 0
    out = capsys.readouterr().out
    assert "1 group(s)" in out and f"#{a}" in out and f"#{b}" in out and "--remove" in out
    assert len(fmod.list_for(db, t)) == 2            # listing deletes nothing

    assert cli.main(["finding-dups", "www.example.com", "--remove", "--dry-run"]) == 0
    assert "would delete" in capsys.readouterr().out
    assert len(fmod.list_for(db, t)) == 2

    assert cli.main(["finding-dups", "www.example.com", "--remove"]) == 0
    out = capsys.readouterr().out
    assert f"deleted" in out and "1 finding(s) deleted" in out
    assert {f["id"] for f in fmod.list_for(db, t)} == {a}

    assert cli.main(["finding-dups", "www.example.com"]) == 0
    assert "no duplicate findings" in capsys.readouterr().out
