"""Plans of the scanners other than ZAP (Nuclei first): proposal, diff, approval, hash check.

A plan is the text the scanner reads (Nuclei: its -config YAML), generated per scanner, target
and selected tag into `scanner_plans`. It stays a proposal until an admin approves it with the
sha256 they were shown; a newer proposal never changes the approved plan, and a run reads only
the approved plan after its hash is checked again. ZAP keeps its own table (`zapgen.py`).
"""
from __future__ import annotations

import hashlib
import json

from . import db as dbmod
from . import tags as tagmod
from . import targets as tmod


class PlanError(Exception):
    pass


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _row(r: dict | None) -> dict | None:
    if r:
        r["plan"] = json.loads(r["plan"])
    return r


def propose(db: dbmod.Database, t: tmod.Target, scanner: str, text: str, plan: dict, actor: str) -> dict:
    """Save a new proposal for the selected tag (an older proposal is superseded)."""
    tag_id = tagmod.selected_id(db, t)
    with db.tx() as conn:
        conn.execute("UPDATE scanner_plans SET status = 'superseded' WHERE scanner = ? AND target_id = ? "
                     "AND tag_id = ? AND status = 'proposed'", (scanner, t.id, tag_id))
        cur = conn.execute("INSERT INTO scanner_plans (scanner, target_id, tag_id, status, text, sha256, plan, "
                           "created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?)",
                           (scanner, t.id, tag_id, "proposed", text, sha(text),
                            json.dumps(plan, ensure_ascii=False), dbmod.utcnow(), actor))
        db.audit(conn, actor, f"{scanner}.generate", target=t.name, plan=cur.lastrowid)
    return get(db, t, cur.lastrowid)


def get(db: dbmod.Database, t: tmod.Target, plan_id: int) -> dict | None:
    return _row(db.one("SELECT * FROM scanner_plans WHERE id = ? AND target_id = ?", (plan_id, t.id)))


def current(db: dbmod.Database, t: tmod.Target, scanner: str, status: str, tag_id: int | None = None) -> dict | None:
    tag_id = tagmod.selected_id(db, t) if tag_id is None else tag_id
    return _row(db.one("SELECT * FROM scanner_plans WHERE scanner = ? AND target_id = ? AND tag_id = ? "
                       "AND status = ? ORDER BY id DESC LIMIT 1", (scanner, t.id, tag_id, status)))


def approve(db: dbmod.Database, t: tmod.Target, scanner: str, plan_id: int, sha256: str, actor: str) -> dict:
    """Approve the current proposal of the selected tag. `sha256` is the hash the approver saw."""
    tag_id = tagmod.selected_id(db, t)
    prop = current(db, t, scanner, "proposed", tag_id)
    if not prop or prop["id"] != plan_id:
        raise PlanError("this proposal is no longer the current one; reload the page")
    if not sha256 or sha256 != prop["sha256"] or sha(prop["text"]) != prop["sha256"]:
        raise PlanError("the proposal changed since it was shown; reload the page")
    with db.tx() as conn:
        conn.execute("UPDATE scanner_plans SET status = 'superseded' WHERE scanner = ? AND target_id = ? "
                     "AND tag_id = ? AND status = 'approved'", (scanner, t.id, tag_id))
        conn.execute("UPDATE scanner_plans SET status = 'approved', approved_at = ?, approved_by = ? WHERE id = ?",
                     (dbmod.utcnow(), actor, plan_id))
        db.audit(conn, actor, f"{scanner}.approve", target=t.name, plan=plan_id, sha256=prop["sha256"])
    return get(db, t, plan_id)


def approved(db: dbmod.Database, t: tmod.Target, scanner: str, title: str) -> dict:
    """The approved plan of the selected tag, after its hash is checked."""
    r = current(db, t, scanner, "approved")
    if not r:
        raise PlanError(f"no approved {title} plan for this tag: generate one and approve it first")
    if sha(r["text"]) != r["sha256"]:
        raise PlanError("the approved plan does not match its recorded hash; generate and approve it again")
    return r


def baseline(db: dbmod.Database, t: tmod.Target, scanner: str) -> tuple[str, str]:
    """(text, label) of the approved plan a new proposal would replace; ("", "") when none."""
    r = current(db, t, scanner, "approved")
    if r:
        return r["text"], f"approved #{r['id']} ({r['approved_at']}, {r['approved_by']})"
    return "", ""
