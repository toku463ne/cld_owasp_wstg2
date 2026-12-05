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
from ipaddress import ip_address
from typing import TYPE_CHECKING

from . import db as dbmod

if TYPE_CHECKING:
    from . import targets as tmod

_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
MAX_NOTE = 300
MAX_CONDITIONS = 4000


def parse_origin(text: str) -> tuple[str, int | None]:
    """An origin override `ip` or `ip:port` (an IPv6 literal is bracketed:
    `[::1]:8443`) as (ip, port|None). Raises TagError on a bad value."""
    text = (text or "").strip()
    if not text:
        return "", None
    host, port = text, None
    if text.startswith("["):                       # [ipv6] or [ipv6]:port
        end = text.find("]")
        if end == -1:
            raise TagError(f"bad origin: {text!r}")
        host, rest = text[1:end], text[end + 1:]
        if rest.startswith(":"):
            port = rest[1:]
        elif rest:
            raise TagError(f"bad origin: {text!r}")
    elif text.count(":") == 1:                      # ipv4:port (an unbracketed IPv6 has many colons)
        host, port = text.split(":")
    try:
        ip = str(ip_address(host))
    except ValueError:
        raise TagError(f"origin is not an IP address: {host!r} (use ip or ip:port)") from None
    if port is not None:
        if not str(port).isdigit() or not 1 <= int(port) <= 65535:
            raise TagError(f"bad origin port: {port!r}")
        port = int(port)
    return ip, port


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


def set_conditions(db: dbmod.Database, target: tmod.Target, name: str, text: str, actor: str) -> None:
    """Set the free-text run conditions of a tag (source address, proxy, WAF/CDN settings,
    whether it went to the origin directly)."""
    tag = need(db, target, name)
    text = (text or "").replace("\r\n", "\n").strip()
    if len(text) > MAX_CONDITIONS:
        raise TagError(f"the conditions are longer than {MAX_CONDITIONS} characters")
    with db.tx() as conn:
        conn.execute("UPDATE tags SET conditions = ? WHERE id = ?", (text, tag["id"]))
        db.audit(conn, actor, "tag.conditions", target=target.name, tag=tag["name"])


def set_origin(db: dbmod.Database, target: tmod.Target, name: str, origin: str,
               authorized: "set[str] | tuple[str, ...]", actor: str) -> str:
    """Set (or clear, with '') a tag's origin override - the IP its collection runs
    connect to instead of resolving the host name, for the origin-direct run around
    the WAF/CDN. The IP must be authorized in the scope (`authorized`). Returns the
    stored value (ip or ip:port)."""
    tag = need(db, target, name)
    ip, port = parse_origin(origin)
    if ip and ip not in authorized:
        raise TagError(f"{ip} is not an authorized origin IP of {target.name}; add it to the scope "
                       "record's origin IPs first")
    stored = "" if not ip else (f"[{ip}]:{port}" if port and ":" in ip else f"{ip}:{port}" if port else ip)
    with db.tx() as conn:
        conn.execute("UPDATE tags SET origin = ? WHERE id = ?", (stored, tag["id"]))
        db.audit(conn, actor, "tag.origin", target=target.name, tag=tag["name"], origin=stored or None)
    return stored


def selected_id(db: dbmod.Database, target: tmod.Target) -> int:
    """The id of the selected tag, 0 when none is selected. Step verdicts, tester reviews,
    evidence comments and AI reviews are kept per this id."""
    row = db.one("SELECT tag_id FROM selected_tags WHERE target_id = ?", (target.id,))
    return row["tag_id"] if row else 0


# Per-tag judgement state: (table, key columns after target_id and tag_id, other columns).
_STATE = (
    ("step_verdicts", "test_id, step", "verdict, updated_at, updated_by"),
    ("test_reviews", "test_id", "no_need, tester_review, updated_at, updated_by, status_override"),
    ("evidence_comments", "evidence_id", "comment, collected, updated_at, updated_by"),
)


def copy_state(conn, target: tmod.Target, src: int, dst: int) -> dict[str, int]:
    """Copy the judgement state of tag id `src` (0 = no tag) to tag id `dst` where `dst`
    has none: step verdicts, tester reviews, evidence comments, and the newest AI review
    of each test. Used when a new tag labels what is already collected, so the verdicts
    given on that evidence go with it. Returns the rows copied per table."""
    out = {}
    if src == dst:
        return out
    for table, keys, cols in _STATE:
        out[table] = conn.execute(
            f"INSERT OR IGNORE INTO {table} (target_id, tag_id, {keys}, {cols})"
            f" SELECT target_id, ?, {keys}, {cols} FROM {table} WHERE target_id = ? AND tag_id = ?",
            (dst, target.id, src)).rowcount
    out["ai_reviews"] = conn.execute(
        "INSERT INTO ai_reviews (target_id, tag_id, test_id, created_at, created_by, answer, review, results)"
        " SELECT target_id, ?, test_id, created_at, created_by, answer, review, results FROM ai_reviews a"
        " WHERE target_id = ? AND tag_id = ?"
        " AND id = (SELECT MAX(id) FROM ai_reviews WHERE target_id = a.target_id AND tag_id = a.tag_id"
        "           AND test_id = a.test_id)"
        " AND NOT EXISTS (SELECT 1 FROM ai_reviews WHERE target_id = a.target_id AND tag_id = ?"
        "                 AND test_id = a.test_id)",
        (dst, target.id, src, dst)).rowcount
    return out


def of_versions(db: dbmod.Database, target: tmod.Target, evidence_id: str) -> dict[int, list[str]]:
    """{version: [tag names]} for the versions of one evidence."""
    out: dict[int, list[str]] = {}
    for r in db.query(
            "SELECT v.version, g.name FROM evidence_version_tags x"
            " JOIN evidence_versions v ON v.id = x.version_id JOIN tags g ON g.id = x.tag_id"
            " WHERE v.target_id = ? AND v.evidence_id = ? ORDER BY g.name", (target.id, evidence_id)):
        out.setdefault(r["version"], []).append(r["name"])
    return out
