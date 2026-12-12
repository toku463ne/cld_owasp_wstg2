"""Findings created from WSTG pages.

Status is open / in progress / closed. closed_at is set when a finding is
closed and cleared when it is reopened. A finding may have a kind
(catalog/finding_kinds.yaml) and a subject; a target never has two findings
with the same (kind, normalized subject), even from different WSTG tests. The CVSS score and severity are
computed from the vector on every read (`cvss.score`), never stored.
"""

from __future__ import annotations

from . import cvss
from . import db as dbmod
from . import tags as tagmod
from . import targets as tmod

STATUSES = ("open", "in progress", "closed")
TEXT_FIELDS = ("title", "summary", "impact", "reproduction", "cvss_rationale")
MAX_TEXT = 100_000


class FindingError(Exception):
    def __init__(self, message: str, existing: int | None = None):
        super().__init__(message)
        self.existing = existing      # id of the finding that already has this key


def normalize_subject(subject: str) -> str:
    """Lower case, single spaces, no surrounding quotes/backticks or trailing '/' '.'."""
    s = " ".join((subject or "").replace("`", " ").split()).strip().strip("'\"").lower()
    return s.rstrip("/.").strip() if len(s) > 1 else s


def normalize_title(title: str) -> str:
    """Lower case, single spaces: the key the kind-less duplicate guard compares on."""
    return " ".join((title or "").split()).lower()


def find_by_key(db: dbmod.Database, target: tmod.Target, kind: str, subject: str,
                exclude: int | None = None) -> int | None:
    if not kind:
        return None
    row = db.one("SELECT id FROM findings WHERE target_id = ? AND kind = ? AND subject = ? AND id != ?",
                 (target.id, kind, normalize_subject(subject), exclude or 0))
    return row["id"] if row else None


def find_by_title(db: dbmod.Database, target: tmod.Target, title: str,
                  exclude: int | None = None) -> int | None:
    """Another finding of the target with the same normalized title. Used only for a
    kind-less finding: a kinded finding is already unique by (kind, subject), so the same
    issue proposed again without a kind (or under a different WSTG test) would otherwise
    escape the duplicate check and be created twice."""
    nt = normalize_title(title)
    if not nt:
        return None
    for r in db.query("SELECT id, title FROM findings WHERE target_id = ? AND id != ? ORDER BY id",
                      (target.id, exclude or 0)):
        if normalize_title(r["title"]) == nt:
            return r["id"]
    return None


def _decorate(row: dict | None) -> dict | None:
    if row is None:
        return None
    row["cvss"] = cvss.try_score(row["cvss_vector"])
    row.setdefault("tags", [])
    return row


# ---- tags: a finding is one record per issue; its tags say under which conditions
# (tags.py) it was reproduced.


def tags_of(db: dbmod.Database, target: tmod.Target) -> dict[int, list[str]]:
    """{finding id: [tag names]} for the target's findings."""
    out: dict[int, list[str]] = {}
    for r in db.query("SELECT x.finding_id, g.name FROM finding_tags x JOIN tags g ON g.id = x.tag_id"
                      " JOIN findings f ON f.id = x.finding_id WHERE f.target_id = ? ORDER BY g.id", (target.id,)):
        out.setdefault(r["finding_id"], []).append(r["name"])
    return out


def set_tag(db: dbmod.Database, target: tmod.Target, finding_id: int, name: str, on: bool, actor: str) -> bool:
    """Record (or remove the record) that a finding was reproduced under a tag.
    False when nothing changed."""
    tag = tagmod.need(db, target, name)
    with db.tx() as conn:
        if not conn.execute("SELECT 1 FROM findings WHERE id = ? AND target_id = ?",
                            (finding_id, target.id)).fetchone():
            raise FindingError("no such finding")
        if on:
            n = conn.execute("INSERT OR IGNORE INTO finding_tags (finding_id, tag_id, created_at, created_by)"
                             " VALUES (?,?,?,?)", (finding_id, tag["id"], dbmod.utcnow(), actor)).rowcount
        else:
            n = conn.execute("DELETE FROM finding_tags WHERE finding_id = ? AND tag_id = ?",
                             (finding_id, tag["id"])).rowcount
        if n:
            db.audit(conn, actor, "finding.tag" if on else "finding.untag", target=target.name,
                     finding=finding_id, tag=tag["name"])
    return bool(n)


def tag_selected(db: dbmod.Database, target: tmod.Target, finding_id: int, actor: str) -> bool:
    """Record that a finding was reproduced under the target's selected tag (if any)."""
    name = tagmod.selected_name(db, target)
    return set_tag(db, target, finding_id, name, True, actor) if name else False


def _clean(data: dict, kinds=None) -> dict:
    out = {}
    for k in TEXT_FIELDS:
        v = (data.get(k) or "").replace("\r\n", "\n").strip()
        if len(v) > MAX_TEXT:
            raise FindingError(f"{k} is too long")
        out[k] = v
    if not out["title"]:
        raise FindingError("a finding needs a title")
    if len(out["title"]) > 300:
        raise FindingError("the title is longer than 300 characters")
    status = data.get("status") or "open"
    if status not in STATUSES:
        raise FindingError(f"status must be one of {', '.join(STATUSES)}")
    out["status"] = status
    vector = (data.get("cvss_vector") or "").strip()
    if vector:
        try:
            vector = cvss.normalize(vector)
        except cvss.CvssError as e:
            raise FindingError(f"CVSS vector: {e}") from None
    out["cvss_vector"] = vector
    kind = (data.get("kind") or "").strip()
    if kind == "other":
        kind = ""
    subject = normalize_subject(data.get("subject") or "")
    if kind and kinds is not None and kind not in kinds:
        raise FindingError(f"unknown finding kind {kind!r}")
    if kind and not subject:
        raise FindingError("a finding with a kind needs a subject (what or where, see the kind)")
    if len(subject) > 300:
        raise FindingError("the subject is longer than 300 characters")
    out["kind"], out["subject"] = kind, subject if kind else ""
    return out


def _check_key(db, target, f: dict, exclude: int | None = None) -> None:
    if (other := find_by_key(db, target, f["kind"], f["subject"], exclude)) is not None:
        raise FindingError(f"finding {other} already covers {f['kind']}: {f['subject']}", existing=other)
    if not f["kind"] and (other := find_by_title(db, target, f["title"], exclude)) is not None:
        raise FindingError(f"finding {other} already has the title {f['title']!r}", existing=other)


def create(db: dbmod.Database, target: tmod.Target, test_id: str, data: dict, actor: str,
           kinds=None) -> int:
    """Create a finding. `kinds`: allowed kind ids (None = not checked).
    Raises FindingError(existing=id) when the target has a finding with the same key."""
    f = _clean(data, kinds)
    _check_key(db, target, f)
    now = dbmod.utcnow()
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT INTO findings (target_id, test_id, title, status, summary, impact, reproduction,"
            " cvss_vector, cvss_rationale, created_at, created_by, updated_at, updated_by, closed_at,"
            " kind, subject) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (target.id, test_id, f["title"], f["status"], f["summary"], f["impact"], f["reproduction"],
             f["cvss_vector"], f["cvss_rationale"], now, actor, now, actor,
             now if f["status"] == "closed" else None, f["kind"], f["subject"]))
        fid = cur.lastrowid
        # Created under the selected tag: reproduced under that condition.
        tag = conn.execute("SELECT tag_id FROM selected_tags WHERE target_id = ?", (target.id,)).fetchone()
        if tag:
            conn.execute("INSERT INTO finding_tags (finding_id, tag_id, created_at, created_by) VALUES (?,?,?,?)",
                         (fid, tag[0], now, actor))
        db.audit(conn, actor, "finding.create", target=target.name, finding=fid, test=test_id)
        return fid


def update(db: dbmod.Database, target: tmod.Target, finding_id: int, data: dict, actor: str,
           kinds=None) -> None:
    old = get(db, target, finding_id)
    if not old:
        raise FindingError("no such finding")
    f = _clean(data, kinds)
    _check_key(db, target, f, exclude=finding_id)
    changed = [k for k in (*TEXT_FIELDS, "status", "cvss_vector", "kind", "subject") if f[k] != old[k]]
    if not changed:
        return
    now = dbmod.utcnow()
    closed_at = old["closed_at"]
    if f["status"] == "closed" and old["status"] != "closed":
        closed_at = now
    elif f["status"] != "closed":
        closed_at = None
    with db.tx() as conn:
        conn.execute(
            "UPDATE findings SET title=?, status=?, summary=?, impact=?, reproduction=?, cvss_vector=?,"
            " cvss_rationale=?, updated_at=?, updated_by=?, closed_at=?, kind=?, subject=?"
            " WHERE id=? AND target_id=?",
            (f["title"], f["status"], f["summary"], f["impact"], f["reproduction"], f["cvss_vector"],
             f["cvss_rationale"], now, actor, closed_at, f["kind"], f["subject"], finding_id, target.id))
        db.audit(conn, actor, "finding.update", target=target.name, finding=finding_id, fields=changed,
                 before={k: old[k] for k in changed})


def delete(db: dbmod.Database, target: tmod.Target, finding_id: int, actor: str) -> dict:
    """Delete a finding (and, by ON DELETE CASCADE, its tag records). Returns the row that
    was deleted. Raises FindingError when there is no such finding."""
    old = get(db, target, finding_id)
    if not old:
        raise FindingError("no such finding")
    with db.tx() as conn:
        conn.execute("DELETE FROM findings WHERE id = ? AND target_id = ?", (finding_id, target.id))
        db.audit(conn, actor, "finding.delete", target=target.name, finding=finding_id,
                 before={"title": old["title"], "kind": old["kind"], "subject": old["subject"],
                         "status": old["status"]})
    return old


def duplicate_groups(db: dbmod.Database, target: tmod.Target) -> list[list[dict]]:
    """Findings of the target that share a normalized title, grouped (only groups of two or
    more). Order inside a group: a finding with a kind first, then oldest id first - the
    first is the natural one to keep. (A finding with a kind is already unique by
    (kind, subject); duplicates arise from kind-less findings, including the same issue
    proposed again under a different WSTG test.)"""
    by_title: dict[str, list[dict]] = {}
    for r in list_for(db, target):
        by_title.setdefault(normalize_title(r["title"]), []).append(r)
    groups = []
    for g in by_title.values():
        if len(g) > 1:
            groups.append(sorted(g, key=lambda r: (r["kind"] == "", r["id"])))
    groups.sort(key=lambda g: g[0]["id"])
    return groups


def remove_duplicates(db: dbmod.Database, target: tmod.Target, actor: str,
                      dry_run: bool = False) -> dict:
    """Resolve the duplicate groups by deleting the kind-less copies, keeping one finding
    per title. The keeper is the finding with a kind if there is exactly one, otherwise the
    oldest. A kinded finding is never deleted; a group with two or more kinded findings
    (distinct issues that happen to share a title) is left for a human and reported under
    "manual". Each deleted finding's tag records are merged onto the keeper first, so which
    conditions the issue was reproduced under is not lost. dry_run reports without writing."""
    out: dict[str, list] = {"deleted": [], "kept": [], "manual": []}
    tagnames = tags_of(db, target)
    for g in duplicate_groups(db, target):
        kinded = [r for r in g if r["kind"]]
        if len(kinded) > 1:
            out["manual"].append(g)
            continue
        keeper = kinded[0] if kinded else g[0]
        out["kept"].append(keeper)
        for r in g:
            if r["id"] == keeper["id"] or r["kind"]:
                continue
            if not dry_run:
                for name in tagnames.get(r["id"], []):
                    set_tag(db, target, keeper["id"], name, True, actor)
                delete(db, target, r["id"], actor)
            out["deleted"].append(r)
    return out


def get(db: dbmod.Database, target: tmod.Target, finding_id: int) -> dict | None:
    f = _decorate(db.one("SELECT * FROM findings WHERE id = ? AND target_id = ?", (finding_id, target.id)))
    if f:
        f["tags"] = tags_of(db, target).get(finding_id, [])
    return f


def list_for(db: dbmod.Database, target: tmod.Target, test_id: str | None = None) -> list[dict]:
    sql, args = "SELECT * FROM findings WHERE target_id = ?", [target.id]
    if test_id:
        sql += " AND test_id = ?"
        args.append(test_id)
    rows = [_decorate(r) for r in db.query(sql + " ORDER BY id", args)]
    tags = tags_of(db, target)
    for r in rows:
        r["tags"] = tags.get(r["id"], [])
    # Highest score first, unrated after rated, then newest update first.
    rows.sort(key=lambda r: r["updated_at"], reverse=True)
    rows.sort(key=lambda r: -(r["cvss"]["score"] if r["cvss"] else -1))
    return rows


# ---- CSV export (for a spreadsheet: Google Sheets File > Import, or Excel) ----------------

CSV_COLUMNS = ("WSTG ID", "CVSS", "Status", "Title", "Summary", "Impact", "Reproduction steps")


def _cell(v: str) -> str:
    """A text cell a spreadsheet will not run as a formula: finding text quotes what the
    target sent, so a leading = + @ (or "-" not followed by a space, e.g. -2+3) gets a '."""
    v = (v or "").replace("\r\n", "\n")
    if v[:1] in ("=", "+", "@", "\t", "\r") or (v[:1] == "-" and v[1:2] not in (" ", "")):
        return "'" + v
    return v


def to_csv(rows: list[dict]) -> str:
    """The findings in list order (highest CVSS first): WSTG ID, CVSS base score (empty when
    not rated), status (open / in progress / closed), title, summary, impact, reproduction steps. Newlines stay inside quoted cells."""
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for r in rows:
        w.writerow([r["test_id"], r["cvss"]["score"] if r.get("cvss") else "", r["status"], _cell(r["title"]),
                    _cell(r["summary"]), _cell(r["impact"]), _cell(r["reproduction"])])
    return buf.getvalue()
