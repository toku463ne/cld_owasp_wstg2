"""Compare one target under two tags (conditions), e.g. `cf-off` and `cf-on`.

`build` reads both tags side by side without changing the selected tag and returns one
dict; the Compare tab, `wstg compare` and the export (`to_markdown`, or the dict as JSON)
all show that dict.

What is compared:

* Evidence, each ID with the newest version carrying each tag: collected / failed / not
  collected, blocked by a WAF/CDN or not, and how much it holds (text lines, files, bytes,
  and the result words the probes print, such as SUSPECTED-* and REFLECTED-*). Evidence a
  tag has no version of is shown as "not collected"; it is never filled from the other tag.
* Origin exposure: public IP addresses that the evidence of both tags contains. When the
  second condition is "behind a CDN", an address from the first condition that still shows
  up is a way around the CDN.
* Tests: status and step verdicts under each tag, the overall verdict of the newest AI
  review, and what the change means (still fails, blocked by the WAF/CDN, new failure...).
* Findings: recorded findings by the tags they were reproduced under, and the CVSS of the
  findings the AI proposed under each tag.
* Warnings when the two sides were not made the same way (recon mode, AI model, evidence
  collected under one tag only).
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import catalog as catmod
from . import cvss
from . import db as dbmod
from . import evidence as evmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config

MAX_TEXT = 4 * 1024 * 1024        # bytes read from one item for lines / result words / addresses
MAX_VERSION = 16 * 1024 * 1024    # bytes read from one version
MAX_FILES = 20000                 # files counted in one version
MODELS_FILE = ".models.json"      # _ai/answers/.models.json: {test id: model} written by `wstg ai-run`

# Result words the probes print for something found.
_FLAG_RE = re.compile(r"\b(?:SUSPECTED|CONFIRMED|REFLECTED)(?:-[A-Za-z]+)*\b|\bACCEPTED\b|\bFRAMED\b")
_V4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_V6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]{1,39}(?![0-9A-Fa-f:])")

NOT_COLLECTED = "not collected"


class CompareError(Exception):
    pass


@dataclass
class Side:
    """One side of a comparison: a target and a tag (tag_id 0 / name '' = no tag)."""
    target: tmod.Target
    tag_id: int
    name: str
    note: str
    conditions: str
    label: str      # for display in text (includes the target name when the two differ)
    origin: str = ""   # the tag's origin-direct IP, when its runs went around the WAF/CDN


# --------------------------------------------------------------------------
# Evidence


def _addresses(text: str) -> set[str]:
    """Public IP addresses in a text (private, loopback, documentation ranges left out)."""
    out = set()
    for m in list(_V4_RE.finditer(text)) + list(_V6_RE.finditer(text)):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if ip.is_global:
            out.add(str(ip))
    return out


def _measure(version: evmod.Version) -> dict:
    """How much one version holds: files and bytes on disk, non-empty lines of its text
    items, the probes' result words, and the public addresses in the text."""
    files = size = 0
    try:
        for p in version.path.rglob("*"):
            if p.is_file() and not p.is_symlink() and p.name != evmod.META:
                files += 1
                size += p.stat().st_size
                if files >= MAX_FILES:
                    break
    except OSError:
        pass
    lines, flags, ips, budget = 0, {}, set(), MAX_VERSION
    for it in version.items:
        if it.type == "image" or budget <= 0:
            continue
        # stderr and the recorded command are not findings
        if Path(it.file).name in ("stderr.txt", "command.txt"):
            continue
        try:
            with (version.path / it.file).open("rb") as fh:
                data = fh.read(min(MAX_TEXT, budget))
        except OSError:
            continue
        budget -= len(data)
        if b"\0" in data[:4096]:
            continue
        text = data.decode("utf-8", "replace")
        lines += sum(1 for ln in text.splitlines() if ln.strip())
        for m in _FLAG_RE.finditer(text):
            flags[m.group(0)] = flags.get(m.group(0), 0) + 1
        ips |= _addresses(text)
    return {"files": files, "bytes": size, "lines": lines, "flags": flags, "ips": ips}


def _tag_rows(db: dbmod.Database, target: tmod.Target, tag_id: int) -> dict[str, dict]:
    """{evidence id: {"complete": newest complete row, "failed": newest failed row newer
    than it}} among the versions of a side. tag_id 0 = no tag (every version of the target,
    as the store reads it with no tag selected); otherwise the versions carrying that tag."""
    if tag_id:
        sql = ("SELECT v.* FROM evidence_versions v JOIN evidence_version_tags x ON x.version_id = v.id"
               " WHERE v.target_id = ? AND x.tag_id = ? ORDER BY v.version")
        args = (target.id, tag_id)
    else:
        sql, args = "SELECT * FROM evidence_versions WHERE target_id = ? ORDER BY version", (target.id,)
    out: dict[str, dict] = {}
    for r in db.query(sql, args):
        d = out.setdefault(r["evidence_id"], {})
        d[r["status"]] = r
        if r["status"] == "complete":
            d.pop("failed", None)            # an older failure before a complete version
    return out


def _side(store: evmod.Store, target: tmod.Target, eid: str, rows: dict) -> dict:
    """One evidence under one tag."""
    row = rows.get("complete")
    failed = rows.get("failed")
    if not row:
        if failed:
            return {"state": "failed", "target": target.name, "version": failed["version"],
                    "created_at": failed["created_at"], "blocked": bool(failed["blocked"]),
                    "blocked_note": failed["blocked_note"]}
        return {"state": NOT_COLLECTED, "target": target.name}
    out = {"state": "collected", "target": target.name, "version": row["version"], "created_at": row["created_at"],
           "blocked": bool(row["blocked"]), "blocked_note": row["blocked_note"],
           "failed_after": bool(failed)}
    v = store.load(target.name, eid, row["version"])
    out.update(_measure(v) if v else {"files": 0, "bytes": 0, "lines": 0, "flags": {}, "ips": set()})
    return out


def _evidence_change(a: dict, b: dict, na: str, nb: str, active: bool) -> tuple[str, str]:
    """(kind, text) of what changed for one evidence from tag a to tag b. kind: same,
    blocked, less, more, incomparable."""
    if a["state"] == NOT_COLLECTED and b["state"] == NOT_COLLECTED:
        return "incomparable", "not collected under either"
    for s, n in ((a, na), (b, nb)):
        if s["state"] == NOT_COLLECTED:
            return "incomparable", f"not collected under {n}"
    if b.get("blocked") and not a.get("blocked"):
        return "blocked", f"blocked by a WAF/CDN under {nb}"
    if a.get("blocked") and not b.get("blocked"):
        return "blocked", f"blocked by a WAF/CDN under {na}"
    if a.get("blocked") and b.get("blocked"):
        return "blocked", "blocked by a WAF/CDN under both"
    for s, n in ((a, na), (b, nb)):
        if s["state"] == "failed":
            return "incomparable", f"collection failed under {n}"
    fa, fb = sum(a["flags"].values()), sum(b["flags"].values())
    if active or fa or fb:
        if fa != fb:
            return ("less" if fb < fa else "more"), f"result words {fa} -> {fb}"
        if a["flags"] != b["flags"]:
            return "more", "different result words"
    if a["lines"] != b["lines"]:
        pct = f" ({(b['lines'] - a['lines']) * 100 // a['lines']:+d}%)" if a["lines"] else ""
        return ("less" if b["lines"] < a["lines"] else "more"), f"lines {a['lines']} -> {b['lines']}{pct}"
    return "same", "same amount"


def _groups(cat: catmod.Catalog, store: evmod.Store, sa: "Side", sb: "Side",
            ra: dict, rb: dict) -> tuple[list[dict], dict, dict]:
    """(evidence groups, {id: side a}, {id: side b}). Each side is a (target, tag) pair;
    the two targets may differ (same type)."""
    na, nb = sa.label, sb.label
    groups = [
        {"key": "recon", "title": "Reconnaissance", "rows": [], "skipped": 0,
         "note": "Automatic read-only evidence. Less found, or a block, under the second side means "
                 "reconnaissance got harder."},
        {"key": "active", "title": "Active probes", "rows": [], "skipped": 0,
         "note": "Automatic evidence that sends active payloads or may change the target. Result words are "
                 "the words a probe prints for something found (SUSPECTED-*, REFLECTED-*, ACCEPTED, FRAMED)."},
        {"key": "manual", "title": "Manual evidence and Tools-tab results", "rows": [], "skipped": 0,
         "note": "Browser captures, uploads, tester notes, and results added from the Tools tab."},
    ]
    by = {g["key"]: g for g in groups}
    sides_a, sides_b = {}, {}
    for ev in cat.evidence.values():
        if ev.target_type != sa.target.type:
            continue
        key = "manual" if ev.kind != "auto" else ("active" if ev.level == "active" or ev.mutating else "recon")
        a = _side(store, sa.target, ev.id, ra.get(ev.id, {}))
        b = _side(store, sb.target, ev.id, rb.get(ev.id, {}))
        if a["state"] == NOT_COLLECTED and b["state"] == NOT_COLLECTED:
            by[key]["skipped"] += 1
            continue
        sides_a[ev.id], sides_b[ev.id] = a, b
        kind, text = _evidence_change(a, b, na, nb, key != "recon")
        by[key]["rows"].append({"id": ev.id, "title": ev.title, "a": a, "b": b, "change": kind,
                                "change_text": text, "tests": cat.tests_using(ev.id)})
    for g in groups:
        g["rows"].sort(key=lambda r: ({"blocked": 0, "less": 1, "more": 2, "incomparable": 3, "same": 4}[r["change"]],
                                      r["id"]))
    return groups, sides_a, sides_b


def _origin(sides_a: dict, sides_b: dict) -> dict:
    """Public addresses by where they appear: in the evidence of both sides, of a only, of b only."""
    def index(sides: dict) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for eid, s in sides.items():
            for ip in s.get("ips", ()):
                out.setdefault(ip, []).append(eid)
        return out

    ia, ib = index(sides_a), index(sides_b)
    key = lambda ip: (ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip)))   # noqa: E731
    return {"both": [{"ip": ip, "a": sorted(ia[ip]), "b": sorted(ib[ip])} for ip in sorted(set(ia) & set(ib), key=key)],
            "only_a": [{"ip": ip, "in": sorted(ia[ip])} for ip in sorted(set(ia) - set(ib), key=key)],
            "only_b": [{"ip": ip, "in": sorted(ib[ip])} for ip in sorted(set(ib) - set(ia), key=key)]}


# --------------------------------------------------------------------------
# Tests, AI reviews, findings


def _verdicts(db: dbmod.Database, target: tmod.Target, tag_id: int) -> dict[str, dict[int, str]]:
    out: dict[str, dict[int, str]] = {}
    for r in db.query("SELECT test_id, step, verdict FROM step_verdicts WHERE target_id = ? AND tag_id = ?",
                      (target.id, tag_id)):
        out.setdefault(r["test_id"], {})[r["step"]] = r["verdict"]
    return out


def _overrides(db: dbmod.Database, target: tmod.Target, tag_id: int) -> dict[str, str]:
    return {r["test_id"]: r["status_override"] for r in db.query(
        "SELECT test_id, status_override FROM test_reviews WHERE target_id = ? AND tag_id = ?",
        (target.id, tag_id)) if r["status_override"]}


def _reviews(db: dbmod.Database, target: tmod.Target, tag_id: int) -> dict[str, dict]:
    """{test id: newest AI review of the tag, parsed}."""
    out = {}
    for r in db.query("SELECT * FROM ai_reviews WHERE target_id = ? AND tag_id = ? ORDER BY id",
                      (target.id, tag_id)):
        try:
            rv = json.loads(r["review"])
        except ValueError:
            continue
        out[r["test_id"]] = {"id": r["id"], "created_at": r["created_at"], "overall": rv.get("overall", "-"),
                             "summary": rv.get("summary", ""), "findings": rv.get("findings") or []}
    return out


def _test_change(sa: str, sb: str, blocked_a: list, blocked_b: list, na: str, nb: str) -> tuple[str, str]:
    """(kind, text). kind: same, blocked, fixed, still, regressed, changed."""
    if sa == "fail" and sb != "fail" and blocked_b:
        return "blocked", f"blocked by the WAF/CDN under {nb}: mitigated, not fixed"
    if sb == "fail" and sa != "fail" and blocked_a:
        return "blocked", f"blocked by the WAF/CDN under {na}: fails once it is reached"
    if sa == "fail" and sb == "fail":
        return "still", "fails under both: the application needs the fix"
    if sa == "fail" and sb == "pass":
        return "fixed", f"fail -> pass under {nb}"
    if sb == "fail" and sa in ("pass", tmod.NO_NEED):
        return "regressed", f"new failure under {nb}"
    if sa == sb:
        if blocked_b and not blocked_a:
            return "blocked", f"same status, but evidence is blocked by the WAF/CDN under {nb}"
        return "same", "same"
    return "changed", f"{sa} -> {sb}"


def _tests(cat: catmod.Catalog, db: dbmod.Database, sa_side: "Side", sb_side: "Side",
           sides_a: dict, sides_b: dict) -> tuple[list[dict], int, dict, dict]:
    va = _verdicts(db, sa_side.target, sa_side.tag_id)
    vb = _verdicts(db, sb_side.target, sb_side.tag_id)
    oa = _overrides(db, sa_side.target, sa_side.tag_id)
    ob = _overrides(db, sb_side.target, sb_side.tag_id)
    ra = _reviews(db, sa_side.target, sa_side.tag_id)
    rb = _reviews(db, sb_side.target, sb_side.tag_id)
    rows, untouched = [], 0
    captures = {eid for eid, _ in catmod.CAPTURE_KINDS.values()}
    target = sa_side.target
    for test in cat.tests.values():
        sc = cat.scenarios.get(test.id)
        if target.type not in test.target_types or not sc or test.merged_into:
            continue
        evs = [e.id for e in cat.evidence_for(test.id)]
        n = len(sc.steps)

        def one(v, o, sides):
            has = any(sides.get(e, {}).get("state") == "collected" for e in evs)
            computed = tmod.status(n, v.get(test.id, {}), has)
            return o.get(test.id) or computed

        sa, sb = one(va, oa, sides_a), one(vb, ob, sides_b)
        if sa == "-" and sb == "-" and test.id not in ra and test.id not in rb:
            untouched += 1
            continue
        # As in the AI import: a challenge inside a browser capture does not block a test.
        blocked_a = [e for e in evs if sides_a.get(e, {}).get("blocked") and e not in captures]
        blocked_b = [e for e in evs if sides_b.get(e, {}).get("blocked") and e not in captures]
        steps = []
        for i in range(1, n + 1):
            x, y = va.get(test.id, {}).get(i, "-"), vb.get(test.id, {}).get(i, "-")
            if x != y:
                steps.append({"step": i, "summary": sc.steps[i - 1].summary, "a": x, "b": y})
        kind, text = _test_change(sa, sb, blocked_a, blocked_b, sa_side.label, sb_side.label)
        rows.append({"id": test.id, "title": test.title, "a": sa, "b": sb,
                     "ai_a": ra.get(test.id, {}).get("overall", ""), "ai_b": rb.get(test.id, {}).get("overall", ""),
                     "blocked_a": blocked_a, "blocked_b": blocked_b, "steps": steps,
                     "change": kind, "change_text": text})
    order = {"regressed": 0, "still": 1, "blocked": 2, "fixed": 3, "changed": 4, "same": 5}
    rows.sort(key=lambda r: (order[r["change"]], r["id"]))
    return rows, untouched, ra, rb


def _score(vector: str) -> dict | None:
    s = cvss.try_score(vector)
    return {"score": s["score"], "severity": s["severity"], "vector": vector} if s else None


def _key(f: dict) -> str:
    if f.get("kind"):
        return f"{f['kind']}|{(f.get('subject') or '').strip().lower()}"
    return "title|" + (f.get("title") or "").strip().lower()


def _recorded_findings(db: dbmod.Database, side: "Side") -> list[dict]:
    """The target's findings that belong to a side: those carrying the side's tag, or all
    of the target's findings for the no-tag side."""
    tags: dict[int, set[str]] = {}
    for r in db.query("SELECT x.finding_id, g.name FROM finding_tags x JOIN tags g ON g.id = x.tag_id"
                      " JOIN findings f ON f.id = x.finding_id WHERE f.target_id = ?", (side.target.id,)):
        tags.setdefault(r["finding_id"], set()).add(r["name"])
    out = []
    for f in db.query("SELECT * FROM findings WHERE target_id = ? ORDER BY id", (side.target.id,)):
        if side.name and side.name not in tags.get(f["id"], set()):
            continue
        out.append({"id": f["id"], "target": side.target.name, "test": f["test_id"], "title": f["title"],
                    "status": f["status"], "kind": f["kind"], "subject": f["subject"],
                    "cvss": _score(f["cvss_vector"])})
    return out


def _findings(db: dbmod.Database, sa: "Side", sb: "Side", ra: dict, rb: dict) -> dict:
    """Recorded findings split into reproduced-under-both / only-a / only-b, and the AI's
    proposals of both sides matched by kind and subject (or title) with their CVSS. When the
    two sides are the same target, a finding carrying both tags is "both" (same id); when the
    targets differ, findings are matched across them by kind+subject (or title)."""
    fa, fb = _recorded_findings(db, sa), _recorded_findings(db, sb)
    rec = {"both": [], "only_a": [], "only_b": [], "neither": 0}
    if sa.target.id == sb.target.id:
        ids_b = {f["id"] for f in fb}
        ids_a = {f["id"] for f in fa}
        rec["both"] = [f for f in fa if f["id"] in ids_b]
        rec["only_a"] = [f for f in fa if f["id"] not in ids_b]
        rec["only_b"] = [f for f in fb if f["id"] not in ids_a]
        tagged = {f["id"] for f in fa} | ids_b
        rec["neither"] = db.one("SELECT COUNT(*) AS n FROM findings WHERE target_id = ?",
                                (sa.target.id,))["n"] - len(tagged) if not sa.name and not sb.name else \
            len(db.query("SELECT f.id FROM findings f WHERE f.target_id = ? AND f.id NOT IN"
                         " (SELECT finding_id FROM finding_tags x JOIN tags g ON g.id = x.tag_id"
                         "  WHERE g.name IN (?, ?))", (sa.target.id, sa.name, sb.name)))
    else:
        kb = {_key(f): f for f in fb}
        ka = {_key(f): f for f in fa}
        rec["both"] = [f for f in fa if _key(f) in kb]
        rec["only_a"] = [f for f in fa if _key(f) not in kb]
        rec["only_b"] = [f for f in fb if _key(f) not in ka]

    proposals = []
    for tid in sorted(set(ra) | set(rb)):
        pa = {_key(f): f for f in ra.get(tid, {}).get("findings", [])}
        pb = {_key(f): f for f in rb.get(tid, {}).get("findings", [])}
        for k in sorted(set(pa) | set(pb)):
            fa_, fb_ = pa.get(k), pb.get(k)
            ca = _score(fa_.get("cvss_vector", "")) if fa_ else None
            cb = _score(fb_.get("cvss_vector", "")) if fb_ else None
            if fa_ and fb_:
                change = "same" if (ca or {}).get("score") == (cb or {}).get("score") else "cvss changed"
            else:
                change = f"only under {sa.label}" if fa_ else f"only under {sb.label}"
            proposals.append({"test": tid, "title": (fa_ or fb_).get("title", ""), "in_a": bool(fa_),
                              "in_b": bool(fb_), "cvss_a": ca, "cvss_b": cb, "change": change})
    proposals.sort(key=lambda p: (p["change"] == "same", p["test"], p["title"]))
    return {"recorded": rec, "proposals": proposals}


# --------------------------------------------------------------------------
# Conditions


def record_model(answers: Path, test_id: str, model: str) -> None:
    """Remember which model wrote an answer file (`wstg ai-run`), for the comparison."""
    path = answers / MODELS_FILE
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    data[test_id] = model
    path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


def _models(store: evmod.Store, target: tmod.Target, tag: str) -> set[str]:
    try:
        data = json.loads((store._ai_folder(target, tag) / "answers" / MODELS_FILE).read_text())
    except (OSError, ValueError):
        return set()
    return {str(v) for v in data.values()} if isinstance(data, dict) else set()


def _warnings(db: dbmod.Database, store: evmod.Store, sa: "Side", sb: "Side",
              groups: list[dict], ra: dict, rb: dict) -> list[str]:
    out = []
    na, nb = sa.label, sb.label
    if sa.target.id != sb.target.id:
        out.append(f"The two sides are different targets ({sa.target.name} and {sb.target.name}). "
                   "They are taken to be the same web server reached through two host names; a difference "
                   "may come from the server treating the host names differently, not only from the WAF/CDN.")

    def modes(side: "Side") -> set[str]:
        return {r["mode"] for r in db.query(
            "SELECT DISTINCT mode FROM jobs WHERE target_id = ? AND tag = ? AND evidence_id = '' AND stale = 0"
            " AND status = 'done'", (side.target.id, side.name))}

    ma, mb = modes(sa), modes(sb)
    label = {"light": "Recon (light)", "full": "Recon (full)", "active": "Active probes"}
    for m in ("light", "full", "active"):
        if (m in ma) != (m in mb):
            did, not_ = (na, nb) if m in ma else (nb, na)
            if m == "light" and "full" in (mb if m in ma else ma):
                continue                      # a full run covers the light one
            out.append(f"{label[m]} was run to the end under {did} but not under {not_}: "
                       "evidence of that run is missing on one side.")
    for g in groups:
        one = [r["id"] for r in g["rows"] if (r["a"]["state"] == NOT_COLLECTED) != (r["b"]["state"] == NOT_COLLECTED)]
        if one:
            more = f", and {len(one) - 8} more" if len(one) > 8 else ""
            out.append(f"{g['title']}: {len(one)} evidence collected on one side only "
                       f"({', '.join(one[:8])}{more}); they cannot be compared.")
    if ra and rb:
        xa, xb = _models(store, sa.target, sa.name), _models(store, sb.target, sb.name)
        if xa and xb and xa != xb:
            out.append(f"The AI reviews were written by different models: {', '.join(sorted(xa))} under {na}, "
                       f"{', '.join(sorted(xb))} under {nb}. Verdict changes may come from the model.")
        elif not xa or not xb:
            who = " and ".join(n for n, x in ((na, xa), (nb, xb)) if not x)
            out.append(f"The AI model of the reviews under {who} is not recorded (answers that were uploaded or "
                       "pasted); check that both sides were reviewed by the same model.")
    elif ra or rb:
        out.append(f"AI reviews exist only under {na if ra else nb}; the AI comparison is one-sided.")
    return out


# --------------------------------------------------------------------------
# The comparison


def _resolve(db: dbmod.Database, target: tmod.Target, tag: str, cross: bool) -> "Side":
    """A side of a comparison. `tag` '' or '-' means the no-tag state (tag id 0, every
    version, as the store reads it with no tag selected); otherwise a tag of `target`."""
    if tag in ("", "-", None):
        name, note, conditions, origin, tag_id = "", "", "", "", 0
    else:
        try:
            row = tagmod.need(db, target, tag)
        except tagmod.TagError as e:
            raise CompareError(str(e)) from None
        name, note, conditions, origin, tag_id = (row["name"], row["note"], row["conditions"],
                                                  row["origin"] or "", row["id"])
    disp = name or "no tag"
    label = f"{target.name}/{disp}" if cross else disp
    return Side(target=target, tag_id=tag_id, name=name, note=note, conditions=conditions,
                label=label, origin=origin)


def build(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
          a_target: tmod.Target, a: str = "", b: str = "", b_target: tmod.Target | None = None) -> dict:
    """Compare one web server under two conditions. The reference side is `a_target` under
    tag `a`; the other side is `b_target` (default `a_target`) under tag `b`. A tag of '' or
    '-' means the no-tag state - so reconnaissance collected before tags existed, or on a
    second host name that was never tagged, is used as it is. The two targets must be the
    same type (both FQDN or both domain); they are taken to be the same web server reached
    through two host names."""
    b_target = b_target or a_target
    if a_target.type != b_target.type:
        raise CompareError(f"{a_target.name} is a {a_target.type} target and {b_target.name} is "
                           f"a {b_target.type} target; compare two targets of the same type")
    cross = a_target.id != b_target.id
    sa, sb = _resolve(db, a_target, a, cross), _resolve(db, b_target, b, cross)
    if sa.target.id == sb.target.id and sa.tag_id == sb.tag_id:
        raise CompareError("choose two different conditions (a different tag, or a different target)")
    groups, sides_a, sides_b = _groups(cat, store, sa, sb, _tag_rows(db, sa.target, sa.tag_id),
                                       _tag_rows(db, sb.target, sb.tag_id))
    tests, untouched, ra, rb = _tests(cat, db, sa, sb, sides_a, sides_b)
    findings = _findings(db, sa, sb, ra, rb)
    origin = _origin(sides_a, sides_b)
    for sides in (sides_a, sides_b):                 # sets are not JSON; the origin section holds them
        for s in sides.values():
            s.pop("ips", None)
    rows = [r for g in groups for r in g["rows"]]
    rec = findings["recorded"]

    def top(items: list[dict]) -> float | None:
        scores = [i["cvss"]["score"] for i in items if i["cvss"]]
        return max(scores) if scores else None

    summary = {
        "evidence": {k: sum(1 for r in rows if r["change"] == k)
                     for k in ("blocked", "less", "more", "same", "incomparable")},
        "blocked_a": sum(1 for r in rows if r["a"].get("blocked")),
        "blocked_b": sum(1 for r in rows if r["b"].get("blocked")),
        "tests": {k: sum(1 for r in tests if r["change"] == k)
                  for k in ("regressed", "still", "blocked", "fixed", "changed", "same")},
        "tests_untouched": untouched,
        "findings_a": len(rec["both"]) + len(rec["only_a"]), "findings_b": len(rec["both"]) + len(rec["only_b"]),
        "top_cvss_a": top(rec["both"] + rec["only_a"]), "top_cvss_b": top(rec["both"] + rec["only_b"]),
        "origin_both": len(origin["both"]),
    }
    return {"target": a_target.name, "type": a_target.type, "a": sa.label, "b": sb.label,
            "target_a": sa.target.name, "target_b": sb.target.name, "cross": cross,
            "note_a": sa.note, "note_b": sb.note, "origin_a": sa.origin, "origin_b": sb.origin,
            "conditions_a": sa.conditions, "conditions_b": sb.conditions, "generated_at": dbmod.utcnow(),
            "warnings": _warnings(db, store, sa, sb, groups, ra, rb),
            "summary": summary, "groups": groups, "origin": origin, "tests": tests, "findings": findings}


# --------------------------------------------------------------------------
# Export


def _cell(s: dict) -> str:
    if s["state"] == NOT_COLLECTED:
        return NOT_COLLECTED
    if s["state"] == "failed":
        return f"failed (v{s['version']})" + (" BLOCKED" if s.get("blocked") else "")
    flags = ", ".join(f"{k} {v}" for k, v in sorted(s["flags"].items()))
    out = f"v{s['version']}: {s['lines']} lines, {s['files']} files"
    if flags:
        out += f"; {flags}"
    if s.get("blocked"):
        out += f"; BLOCKED ({s['blocked_note']})"
    return out


def _md(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _cvss(c: dict | None) -> str:
    return f"{c['score']} {c['severity']}" if c else "-"


def to_markdown(d: dict) -> str:
    a, b, s = d["a"], d["b"], d["summary"]
    out = [f"# {d['target']}: {a} compared with {b}", "",
           f"Generated {d['generated_at']}. Reference: `{a}`" + (f" ({d['note_a']})" if d["note_a"] else "")
           + f"; compared: `{b}`" + (f" ({d['note_b']})" if d["note_b"] else "") + ".", ""]
    for n, origin in ((a, d.get("origin_a")), (b, d.get("origin_b"))):
        if origin:
            out += [f"**Origin-direct, {n}:** collected against the origin IP `{origin}`, around the WAF/CDN "
                    "(host name and TLS SNI unchanged).", ""]
    for n, cond in ((a, d.get("conditions_a")), (b, d.get("conditions_b"))):
        if cond:
            out += [f"**Run conditions, {n}:** {_md(cond)}", ""]
    if d["warnings"]:
        out += ["## Warnings", ""] + [f"- {w}" for w in d["warnings"]] + [""]
    t, e = s["tests"], s["evidence"]
    out += ["## Summary", "",
            f"- Tests: {t['still']} fail under both (application fix needed), {t['blocked']} blocked by the WAF/CDN "
            f"(mitigated, not fixed), {t['fixed']} fail -> pass, {t['regressed']} new failures under {b}, "
            f"{t['changed']} other changes, {t['same']} the same.",
            f"- Evidence: {e['blocked']} blocked by a WAF/CDN, {e['less']} with less found under {b}, "
            f"{e['more']} with more or different, {e['same']} the same, {e['incomparable']} not comparable.",
            f"- Findings reproduced: {s['findings_a']} under {a} (highest CVSS {s['top_cvss_a'] or '-'}), "
            f"{s['findings_b']} under {b} (highest CVSS {s['top_cvss_b'] or '-'}).",
            f"- Public addresses in the evidence of both tags: {s['origin_both']}.", ""]
    for g in d["groups"]:
        out += [f"## {g['title']}", "", g["note"], ""]
        if g["rows"]:
            out += [f"| Evidence | {a} | {b} | Change |", "|---|---|---|---|"]
            out += [f"| {r['id']} | {_md(_cell(r['a']))} | {_md(_cell(r['b']))} | {_md(r['change_text'])} |"
                    for r in g["rows"]]
        else:
            out.append("Nothing collected under either tag.")
        if g["skipped"]:
            out += ["", f"{g['skipped']} more evidence not collected under either tag."]
        out.append("")
    o = d["origin"]
    out += ["## Origin exposure", "",
            f"Public IP addresses found in the evidence. An address that the evidence of both tags contains is "
            f"still visible under {b}: if it is the server's own address, the WAF/CDN can be bypassed by "
            "connecting to it directly. Addresses of third parties (name servers, mail, CDN) are listed too; "
            "judge each one.", ""]
    if o["both"]:
        out += [f"| Address | In {a} | In {b} |", "|---|---|---|"]
        out += [f"| {i['ip']} | {', '.join(i['a'])} | {', '.join(i['b'])} |" for i in o["both"]]
    else:
        out.append("No public address appears under both tags.")
    for key, name in (("only_a", a), ("only_b", b)):
        if o[key]:
            shown = ", ".join(i["ip"] for i in o[key][:40]) + (f", and {len(o[key]) - 40} more" if len(o[key]) > 40 else "")
            out += ["", f"Only under {name} ({len(o[key])}): {shown}"]
    out += ["", "## Tests", ""]
    if d["tests"]:
        out += [f"| Test | {a} | {b} | AI {a} | AI {b} | Change |", "|---|---|---|---|---|---|"]
        for r in d["tests"]:
            out.append(f"| {r['id']} {_md(r['title'])} | {r['a']} | {r['b']} | {r['ai_a'] or '-'} | {r['ai_b'] or '-'} "
                       f"| {_md(r['change_text'])} |")
        steps = [(r, st) for r in d["tests"] for st in r["steps"]]
        if steps:
            out += ["", "### Step verdict changes", ""]
            out += [f"- {r['id']} step {st['step']} ({_md(st['summary'])}): {st['a']} -> {st['b']}" for r, st in steps]
    else:
        out.append("No test was judged under either tag.")
    if s["tests_untouched"]:
        out += ["", f"{s['tests_untouched']} tests not started under either tag."]
    rec = d["findings"]["recorded"]
    out += ["", "## Findings", ""]
    for key, title in (("both", f"Reproduced under both {a} and {b}"), ("only_a", f"Only under {a}"),
                       ("only_b", f"Only under {b}")):
        out += [f"### {title}", ""]
        out += [f"- #{f['id']} [{f['test']}] {_md(f['title'])} ({f['status']}, CVSS {_cvss(f['cvss'])})"
                for f in rec[key]] or ["None."]
        out.append("")
    if rec["neither"]:
        out += [f"{rec['neither']} findings carry neither tag.", ""]
    props = d["findings"]["proposals"]
    if props:
        out += ["### Findings proposed by the AI reviews", "",
                f"| Test | Finding | CVSS {a} | CVSS {b} | Change |", "|---|---|---|---|---|"]
        out += [f"| {p['test']} | {_md(p['title'])} | {_cvss(p['cvss_a']) if p['in_a'] else 'not proposed'} "
                f"| {_cvss(p['cvss_b']) if p['in_b'] else 'not proposed'} | {p['change']} |" for p in props]
        out.append("")
    return "\n".join(out).rstrip() + "\n"
