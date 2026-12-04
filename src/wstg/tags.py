"""Tags: labels that say under which condition evidence was collected.

A tag (e.g. `cf-off`, `cf-on`) belongs to one target and is put on evidence
versions; one version can carry several tags. A target has at most one selected
tag. While a tag is selected, every new evidence version gets it, and "the
latest version" of an evidence means the newest complete version that carries
it - so evidence collected under another tag counts as not collected here, and
collecting it again under this tag leaves the other tag's versions as they are.

This module is the database side only. The evidence store (`evidence.Store`)
tags new versions, moves the `latest` links, and changes the selected tag.
"""

from __future__ import annotations

import re

from . import db as dbmod
from . import targets as tmod

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
MAX_NOTE = 300


class TagError(Exception):
    pass


def normalize(name: str) -> str:
    name = (name or "").strip().lower()
    if not _NAME_RE.fullmatch(name):
        raise TagError(f"not a valid tag name: {name!r} (lower-case letters, digits, '.', '_', '-'; "
                       "starts with a letter or digit; at most 32 characters)")
    return name


def list_all(db: dbmod.Database, target: tmod.Target) -> list[dict]:
    """The target's tags, oldest first, each with `versions` (how many evidence versions
    carry it) and `evidence` (how many evidence IDs have a complete version with it)."""
    return db.query(
        "SELECT g.*, COUNT(x.version_id) AS versions,"
        " COUNT(DISTINCT CASE WHEN v.status = 'complete' THEN v.evidence_id END) AS evidence"
        " FROM tags g LEFT JOIN evidence_version_tags x ON x.tag_id = g.id"
        " LEFT JOIN evidence_versions v ON v.id = x.version_id"
        " WHERE g.target_id = ? GROUP BY g.id ORDER BY g.id", (target.id,))


def get(db: dbmod.Database, target: tmod.Target, name: str) -> dict | None:
    return db.one("SELECT * FROM tags WHERE target_id = ? AND name = ?", (target.id, (name or "").strip().lower()))


def need(db: dbmod.Database, target: tmod.Target, name: str) -> dict:
    tag = get(db, target, name)
    if not tag:
        raise TagError(f"{target.name} has no tag {name!r}")
    return tag


def create(db: dbmod.Database, target: tmod.Target, name: str, actor: str, note: str = "") -> dict:
    name = normalize(name)
    with db.tx() as conn:
        if conn.execute("SELECT 1 FROM tags WHERE target_id = ? AND name = ?", (target.id, name)).fetchone():
            raise TagError(f"{target.name} already has the tag {name}")
        conn.execute("INSERT INTO tags (target_id, name, note, created_at, created_by) VALUES (?,?,?,?,?)",
                     (target.id, name, (note or "").strip()[:MAX_NOTE], dbmod.utcnow(), actor))
        db.audit(conn, actor, "tag.create", target=target.name, tag=name)
    return get(db, target, name)


def selected(db: dbmod.Database, target: tmod.Target) -> dict | None:
    """The selected tag of a target, or None."""
    return db.one("SELECT g.* FROM selected_tags s JOIN tags g ON g.id = s.tag_id WHERE s.target_id = ?",
                  (target.id,))


def selected_name(db: dbmod.Database, target: tmod.Target) -> str:
    tag = selected(db, target)
    return tag["name"] if tag else ""


def of_versions(db: dbmod.Database, target: tmod.Target, evidence_id: str) -> dict[int, list[str]]:
    """{version: [tag names]} for the versions of one evidence."""
    out: dict[int, list[str]] = {}
    for r in db.query(
            "SELECT v.version, g.name FROM evidence_version_tags x"
            " JOIN evidence_versions v ON v.id = x.version_id JOIN tags g ON g.id = x.tag_id"
            " WHERE v.target_id = ? AND v.evidence_id = ? ORDER BY g.name", (target.id, evidence_id)):
        out.setdefault(r["version"], []).append(r["name"])
    return out
