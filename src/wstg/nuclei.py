"""Nuclei: the plan (a Nuclei -config file) and the results (JSONL export -> hits -> WSTG tests).

The plan is rendered from the Jinja template `catalog/nuclei/plan.yaml.j2` (WSTG_NUCLEI_TEMPLATE
overrides it) and saved as a proposal in `scanner_plans` (scanplan.py); an admin approves it
with the sha256 they read, and only then can it run (nuclei_run.py).

What the plan may say is fenced after rendering, whatever the template does:
  - `target` is exactly the scope record's base URL (no other host);
  - only the keys of ALLOWED_KEYS (no proxy, header, secret file, interactsh server, headless,
    code, fuzzing, update or redirect-following keys);
  - template folders inside the read-only templates mount; `no-interactsh: true` (never a
    public out-of-band server; the self-hosted one comes with S4).

A hit is material for the judge, never a pass: it is linked to WSTG tests by the rules of
`catalog/nuclei/wstg.yaml`, shown on the WSTG page, and marked confirmed / false positive by a
person.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import scanplan
from . import tags as tagmod
from . import targets as tmod
from .config import Config

SCANNER = "nuclei"
TITLE = "Nuclei"
EVIDENCE_ID = "nuclei-report"
NUCLEI_DIR = catmod.CATALOG_DIR / "nuclei"
DEFAULT_TEMPLATE = NUCLEI_DIR / "plan.yaml.j2"
MOUNT = "/templates"                     # where the templates folder is mounted in the container

SEVERITIES = ("info", "low", "medium", "high", "critical")
DEFAULT_SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_RATE = 20                        # requests per second
MAX_RATE = 150
DEFAULT_CONCURRENCY = 10
TEMPLATE_FOLDERS = ("http/", "ssl/")     # not network/dns/code/file/headless/javascript/dast
# Left out: third-party hosts (osint, token-spray), lockout-prone (default logins), fuzzing.
EXCLUDE_FOLDERS = ("http/osint/", "http/token-spray/", "http/default-logins/", "http/fuzzing/")
EXCLUDE_TAGS = ("dos", "fuzz", "fuzzing", "intrusive", "bruteforce", "brute-force", "default-login",
                "osint", "token-spray", "headless", "oast")
ALLOWED_KEYS = {"target", "templates", "exclude-templates", "tags", "exclude-tags", "severity",
                "exclude-severity", "exclude-id", "template-id", "rate-limit", "concurrency", "bulk-size",
                "timeout", "retries", "max-host-error", "no-interactsh", "follow-host-redirects",
                "disable-update-check"}
MAX_HITS = 20_000
VERDICTS = ("-", "confirmed", "false-positive")
_SEV_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"


class NucleiError(Exception):
    pass


# ---- the plan --------------------------------------------------------------------------

def template_path(cfg: Config) -> Path:
    return Path(cfg.nuclei_template).expanduser() if cfg.nuclei_template else DEFAULT_TEMPLATE


def templates_problem(cfg: Config) -> str:
    """"" when the nuclei-templates folder holds the folders the plan uses, else what is wrong."""
    d = cfg.nuclei_templates_dir()
    if not d.is_dir():
        return f"the nuclei-templates folder {d} does not exist (scripts/setup-kali.sh downloads it; " \
               "or set WSTG_NUCLEI_TEMPLATES)"
    missing = [f for f in TEMPLATE_FOLDERS if not (d / f).is_dir()]
    if missing:
        return f"the nuclei-templates folder {d} has no {', '.join(missing)}"
    return ""


def templates_info(cfg: Config) -> dict:
    """What the run read: number of template files and the newest one's time (no hashing)."""
    d = cfg.nuclei_templates_dir()
    n, newest = 0, 0.0
    for f in TEMPLATE_FOLDERS:
        for p in (d / f).rglob("*.yaml"):
            n += 1
            try:
                newest = max(newest, p.stat().st_mtime)
            except OSError:
                pass
    stamp = datetime.fromtimestamp(newest, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if newest else ""
    return {"folder": str(d), "files": n, "newest": stamp}


def _severities(values) -> list[str]:
    vals = [v for v in SEVERITIES if v in set(values or ())]
    if not vals:
        raise NucleiError("choose at least one severity")
    return vals


def build_draft(cfg: Config, db: dbmod.Database, t: tmod.Target, *, severities=None,
                rate_limit: int | None = None) -> dict:
    from . import zapgen
    if t.type != "fqdn":
        raise NucleiError("a Nuclei plan needs an FQDN target")
    scope = tmod.get_scope(db, t)
    probs = tmod.scope_problems(scope)
    if probs:
        raise NucleiError("the scope record does not allow it yet: " + "; ".join(probs))
    try:
        urls, _ = zapgen.scope_paths(scope, scope.base_url or f"https://{t.name}")
    except zapgen.ZapError as e:
        raise NucleiError(str(e)) from None
    prob = templates_problem(cfg)
    if prob:
        raise NucleiError(prob)
    rate = DEFAULT_RATE if rate_limit in (None, "") else int(rate_limit)
    if not 1 <= rate <= MAX_RATE:
        raise NucleiError(f"the rate limit must be 1..{MAX_RATE} requests per second")
    tdir = cfg.nuclei_templates_dir()
    sev = _severities(severities if severities is not None else DEFAULT_SEVERITIES)
    warnings = []
    if "info" in sev:
        warnings.append("severity info included: many technology / exposure detections, more requests")
    tag = tagmod.selected(db, t)
    return {"target": t.name, "tag": tag["name"] if tag else "", "targets": urls,
            "templates": [f"{MOUNT}/{f}" for f in TEMPLATE_FOLDERS],
            "exclude_templates": [f"{MOUNT}/{f}" for f in EXCLUDE_FOLDERS if (tdir / f).is_dir()],
            "exclude_tags": list(EXCLUDE_TAGS), "severities": sev, "rate_limit": rate,
            "concurrency": DEFAULT_CONCURRENCY, "warnings": warnings}


def render(draft: dict, template_text: str, now: str | None = None) -> str:
    """Fill the template, then fence the result (see the module docstring)."""
    import jinja2

    from .zapgen import _jinja
    tv = dict(draft, generated=now or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    try:
        text = _jinja().from_string(template_text).render(**tv)
    except jinja2.TemplateError as e:
        raise NucleiError(f"the Nuclei template cannot be rendered: {e}") from None
    check_text(text, draft["targets"])
    return text


def check_text(text: str, targets: list[str]) -> dict:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise NucleiError(f"the plan is not valid YAML: {e}") from None
    if not isinstance(doc, dict):
        raise NucleiError("the plan is not a YAML mapping")
    extra = sorted(set(doc) - ALLOWED_KEYS)
    if extra:
        raise NucleiError(f"the plan uses keys the tool does not allow: {', '.join(extra)}")
    if doc.get("target") != list(targets):
        raise NucleiError("the template changes the targets (target must be exactly the scope record's base URL)")
    if doc.get("no-interactsh") is not True:
        raise NucleiError("the plan must say no-interactsh: true (no out-of-band server until a self-hosted one)")
    for key in ("templates", "exclude-templates"):
        for p in doc.get(key) or []:
            if not isinstance(p, str) or not p.startswith(MOUNT + "/") or ".." in p:
                raise NucleiError(f"{key} must name folders inside {MOUNT}/: {p!r}")
    if not doc.get("templates"):
        raise NucleiError("the plan names no template folder")
    return doc


def generate(cfg: Config, db: dbmod.Database, t: tmod.Target, actor: str, *, severities=None,
             rate_limit: int | None = None) -> dict:
    tp = template_path(cfg)
    if not tp.is_file():
        raise NucleiError(f"Nuclei template not found: {tp} (set WSTG_NUCLEI_TEMPLATE)")
    draft = build_draft(cfg, db, t, severities=severities, rate_limit=rate_limit)
    text = render(draft, tp.read_text())
    return scanplan.propose(db, t, SCANNER, text, {"draft": draft}, actor)


def approved(db: dbmod.Database, t: tmod.Target) -> dict:
    try:
        return scanplan.approved(db, t, SCANNER, TITLE)
    except scanplan.PlanError as e:
        raise NucleiError(str(e)) from None


# ---- results ---------------------------------------------------------------------------

def _cut(v, n: int = 300) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + "..."


def parse(data: bytes) -> dict:
    """Hits of a JSONL export (one JSON object per line; a JSON array is read too)."""
    text = data.decode("utf-8", "replace").strip()
    if text.startswith("["):
        try:
            objs = json.loads(text)
        except ValueError as e:
            raise NucleiError(f"not a Nuclei JSON/JSONL export: {e}") from None
        lines = objs if isinstance(objs, list) else []
        bad = 0
    else:
        lines, bad = [], 0
        for raw in text.splitlines():
            if not raw.strip():
                continue
            try:
                lines.append(json.loads(raw))
            except ValueError:
                bad += 1
    hits = []
    for o in lines:
        if not isinstance(o, dict) or not o.get("template-id"):
            bad += 1
            continue
        info = o.get("info") or {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [x.strip() for x in tags.split(",")]
        hits.append({"rule_id": str(o["template-id"]), "name": str(info.get("name") or ""),
                     "severity": str(info.get("severity") or "").lower(),
                     "url": str(o.get("matched-at") or o.get("url") or o.get("host") or ""),
                     "matcher": str(o.get("matcher-name") or ""),
                     "extracted": _cut(", ".join(map(str, o.get("extracted-results") or []))),
                     "tags": [str(x).lower() for x in tags if x]})
    if lines and not hits:
        raise NucleiError("no Nuclei hit in the file (each line must be a JSON object with template-id)")
    if not lines and text and bad:
        raise NucleiError("not a Nuclei JSONL export")
    truncated = len(hits) > MAX_HITS
    return {"hits": hits[:MAX_HITS], "bad_lines": bad, "truncated": truncated}


# ---- what the run itself says: the log's stats line and the error log ------------------

ERROR_LOG = "errors.jsonl"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|\[\d+(?:;\d+)*m")
_STATS_RE = re.compile(r"Matched: (\d+) \| Errors: (\d+) \| Requests: (\d+)/(\d+)")
_RUNTIME_RE = re.compile(r"Found (\d+) templates? with runtime error")
_LOADED_RE = re.compile(r"Templates loaded for current scan: (\d+)")
_DONE_RE = re.compile(r"Scan completed in .*?(\d+) matches? found")
_ERROR_CLASSES = [("timeout", re.compile(r"timeout|deadline exceeded|timed out", re.I)),
                  ("connection refused", re.compile(r"connection refused", re.I)),
                  ("connection reset / closed", re.compile(r"connection reset|broken pipe|\bEOF\b|closed", re.I)),
                  ("name resolution", re.compile(r"no such host|lookup |dns", re.I)),
                  ("TLS", re.compile(r"tls|x509|certificate|handshake", re.I)),
                  ("too many redirects", re.compile(r"redirect", re.I))]
_NOISE_RE = re.compile(r"https?://\S+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b|\[[0-9a-f:]+\](?::\d+)?|\b\d+\b", re.I)


def log_stats(text: str) -> dict:
    """What Nuclei's own log says about the run: the last stats line (matched, errors,
    requests sent / planned), templates loaded, templates with a runtime error (not run),
    and whether it printed "Scan completed"."""
    text = _ANSI_RE.sub("", text)
    out = {"matched": None, "errors": None, "requests": None, "planned": None, "loaded": None,
           "runtime_errors": 0, "completed": False}
    for m in _STATS_RE.finditer(text):
        out.update(matched=int(m[1]), errors=int(m[2]), requests=int(m[3]), planned=int(m[4]))
    if m := _LOADED_RE.search(text):
        out["loaded"] = int(m[1])
    if m := _RUNTIME_RE.search(text):
        out["runtime_errors"] = int(m[1])
    if m := _DONE_RE.search(text):
        out["completed"] = True
        out["matched"] = int(m[1]) if out["matched"] is None else out["matched"]
    return out


def error_class(message: str) -> str:
    for name, rx in _ERROR_CLASSES:
        if rx.search(message):
            return name
    return "other"


def error_summary(data: bytes, top: int = 10) -> dict:
    """Nuclei's error log (-elog, one JSON object per line) counted by kind of error, by
    message (URLs, addresses and numbers taken out) and by template."""
    from collections import Counter
    kinds, msgs, tmpls = Counter(), Counter(), Counter()
    n = 0
    for raw in data.decode("utf-8", "replace").splitlines():
        if not raw.strip():
            continue
        try:
            o = json.loads(raw)
        except ValueError:
            o = {"error": raw}
        if not isinstance(o, dict):
            continue
        n += 1
        err = str(o.get("error") or o.get("err") or o.get("message") or "")
        kinds[error_class(err) if not o.get("kind") else f"{error_class(err)} ({o['kind']})"] += 1
        msgs[_cut(_NOISE_RE.sub("N", err), 160)] += 1
        if o.get("template"):
            tmpls[str(o["template"])] += 1
    return {"total": n, "kinds": kinds.most_common(), "messages": msgs.most_common(top),
            "templates": tmpls.most_common(top)}


def summary_text(stats: dict, errs: dict | None) -> str:
    lines = ["# What Nuclei said about this run (from nuclei.log and its error log)"]
    lines.append(f"matches: {stats['matched'] if stats['matched'] is not None else '?'}")
    if stats["requests"] is not None:
        lines.append(f"requests: {stats['requests']} sent of {stats['planned']} planned; "
                     f"{stats['errors']} ended in an error")
    if stats["loaded"] is not None:
        lines.append(f"templates loaded: {stats['loaded']}; with a runtime error (not run): {stats['runtime_errors']}")
    lines.append("scan completed: " + ("yes" if stats["completed"] else "no 'Scan completed' line in the log"))
    if errs and errs["total"]:
        lines += ["", f"error log: {errs['total']} line(s)", "by kind:"]
        lines += [f"  {n:6d}  {k}" for k, n in errs["kinds"]]
        lines += ["most common messages (URLs, addresses and numbers shown as N):"]
        lines += [f"  {n:6d}  {k}" for k, n in errs["messages"]]
        if errs["templates"]:
            lines += ["templates with the most errors:"]
            lines += [f"  {n:6d}  {k}" for k, n in errs["templates"]]
    return "\n".join(lines) + "\n"


def run_warnings(stats: dict, errs: dict | None) -> list[str]:
    """Report warnings from the run's own numbers: what was not tested is never a pass."""
    out = []
    if stats["errors"]:
        pct = f" ({100 * stats['errors'] / stats['requests']:.1f}%)" if stats["requests"] else ""
        top = f"; mostly {errs['kinds'][0][0]}" if errs and errs["kinds"] else ""
        out.append(f"{stats['errors']} of {stats['requests']} requests ended in an error{pct}{top}: those "
                   "checks were not made, so no match there is not a pass (see errors-summary.txt)")
    if stats["runtime_errors"]:
        out.append(f"{stats['runtime_errors']} templates did not run (runtime error: written for another "
                   "Nuclei version, or broken); update the templates folder (WSTG_NUCLEI_TEMPLATES) to cover them")
    if stats["matched"] is not None and not stats["completed"]:
        out.append("the log has no 'Scan completed' line: the scan may have stopped before the end")
    return out


def load_map(path: Path | None = None) -> list[dict]:
    doc = yaml.safe_load((path or NUCLEI_DIR / "wstg.yaml").read_text()) or {}
    return doc.get("rules") or []


def check_map(rules: list[dict], known: set[str]) -> list[str]:
    """Problems of the WSTG map (for catalog tests)."""
    probs = []
    for i, r in enumerate(rules):
        if not (r.get("tags") or r.get("id") or r.get("matcher")):
            probs.append(f"rule {i}: needs tags, id or matcher")
        for k in ("id", "matcher"):
            if r.get(k):
                try:
                    re.compile(r[k])
                except re.error as e:
                    probs.append(f"rule {i}: {k} is not a regular expression: {e}")
        for tid in r.get("wstg") or []:
            if tid not in known:
                probs.append(f"rule {i}: unknown WSTG test {tid}")
        if not r.get("wstg"):
            probs.append(f"rule {i}: no WSTG test")
    return probs


def link(hit: dict, rules: list[dict]) -> list[str]:
    out: list[str] = []
    for r in rules:
        if (set(r.get("tags") or ()) & set(hit["tags"])) \
                or (r.get("id") and re.search(r["id"], hit["rule_id"])) \
                or (r.get("matcher") and hit["matcher"] and re.search(r["matcher"], hit["matcher"])):
            out += [x for x in r["wstg"] if x not in out]
    return out


def import_report(db: dbmod.Database, store: evmod.Store, cat: catmod.Catalog, t: tmod.Target,
                  data: bytes, filename: str, actor: str) -> dict:
    """A JSONL file of a run made by hand: stored as a new version of nuclei-report, then indexed."""
    if t.type != "fqdn":
        raise NucleiError("Nuclei results belong to an FQDN target")
    rep = parse(data)
    v = store.add_file(t, EVIDENCE_ID, data, filename or "nuclei.jsonl", f"Nuclei results ({len(rep['hits'])} hits)",
                       actor)
    return index_report(db, cat, t, filename, v.version, actor, parsed=rep)


def index_report(db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, filename: str, version: int,
                 actor: str, *, parsed: dict, job: int | None = None, notes=()) -> dict:
    known = set(cat.tests)
    rules = load_map()
    warnings = list(notes)
    if parsed["truncated"]:
        warnings.append(f"only the first {MAX_HITS} hits were indexed")
    if parsed["bad_lines"]:
        warnings.append(f"{parsed['bad_lines']} line(s) of the file were not Nuclei hits and were skipped")
    tag_id = tagmod.selected_id(db, t)
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT INTO scanner_reports (scanner, target_id, tag_id, evidence_ver, file_name, hits, job_id, "
            "warnings, imported_at, imported_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (SCANNER, t.id, tag_id, version, evmod.safe_name(filename or "nuclei.jsonl"), len(parsed["hits"]),
             job, json.dumps(warnings), dbmod.utcnow(), actor))
        rid = cur.lastrowid
        conn.executemany(
            "INSERT INTO scanner_hits (report_id, target_id, tag_id, rule_id, name, severity, url, matcher, "
            "extracted, tags, wstg) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [(rid, t.id, tag_id, h["rule_id"], h["name"], h["severity"], h["url"], h["matcher"], h["extracted"],
              ",".join(h["tags"]), " ".join(x for x in link(h, rules) if x in known)) for h in parsed["hits"]])
        db.audit(conn, actor, "nuclei.report.import", target=t.name, report=rid, hits=len(parsed["hits"]),
                 evidence_version=version, job=job)
    return report(db, t, rid)


def report(db: dbmod.Database, t: tmod.Target, report_id: int) -> dict | None:
    r = db.one("SELECT * FROM scanner_reports WHERE id = ? AND target_id = ? AND scanner = ?",
               (report_id, t.id, SCANNER))
    if r:
        r["warnings"] = json.loads(r["warnings"] or "[]")
    return r


def latest_report(db: dbmod.Database, t: tmod.Target, tag_id: int | None = None) -> dict | None:
    tag_id = tagmod.selected_id(db, t) if tag_id is None else tag_id
    r = db.one("SELECT id FROM scanner_reports WHERE scanner = ? AND target_id = ? AND tag_id = ? "
               "ORDER BY id DESC LIMIT 1", (SCANNER, t.id, tag_id))
    return report(db, t, r["id"]) if r else None


def hits(db: dbmod.Database, report_id: int, test_id: str | None = None) -> list[dict]:
    rows = db.query(f"SELECT * FROM scanner_hits WHERE report_id = ? ORDER BY {_SEV_ORDER}, rule_id, url, id",
                    (report_id,))
    for r in rows:
        r["wstg"] = r["wstg"].split()
    if test_id:
        rows = [r for r in rows if test_id in r["wstg"]]
    return rows


def by_test(db: dbmod.Database, t: tmod.Target) -> dict[str, dict]:
    """{WSTG id: {"hits", "open", "false_positive"}} from the latest report of the selected tag."""
    rep = latest_report(db, t)
    out: dict[str, dict] = {}
    if not rep:
        return out
    for h in hits(db, rep["id"]):
        for tid in h["wstg"]:
            d = out.setdefault(tid, {"hits": 0, "open": 0, "false_positive": 0})
            d["hits"] += 1
            d["false_positive" if h["verdict"] == "false-positive" else "open"] += 1
    return out


def set_verdict(db: dbmod.Database, t: tmod.Target, hit_id: int, verdict: str, actor: str) -> None:
    if verdict not in VERDICTS:
        raise NucleiError(f"verdict must be one of {', '.join(VERDICTS)}")
    r = db.one("SELECT h.id, h.rule_id FROM scanner_hits h JOIN scanner_reports r ON r.id = h.report_id "
               "WHERE h.id = ? AND h.target_id = ? AND h.tag_id = ? AND r.scanner = ?",
               (hit_id, t.id, tagmod.selected_id(db, t), SCANNER))
    if not r:
        raise NucleiError("no such hit under the selected tag")
    with db.tx() as conn:
        conn.execute("UPDATE scanner_hits SET verdict = ?, verdict_by = ?, verdict_at = ? WHERE id = ?",
                     (verdict, actor, dbmod.utcnow(), hit_id))
        db.audit(conn, actor, "nuclei.hit.verdict", target=t.name, hit=hit_id, rule=r["rule_id"], verdict=verdict)


PROMPT_HITS = 20


def prompt_lines(db: dbmod.Database, t: tmod.Target, test_id: str) -> list[str]:
    """The Nuclei hits linked to one test, for its AI prompt ([] when there are none);
    hits a person marked false positive left out."""
    rep = latest_report(db, t)
    if not rep:
        return []
    rows = hits(db, rep["id"], test_id)
    kept = [h for h in rows if h["verdict"] != "false-positive"]
    if not kept:
        return []
    fp = len(rows) - len(kept)
    out = [f"Nuclei results #{rep['id']} ({rep['imported_at']}, evidence nuclei-report v{rep['evidence_ver']}): "
           f"{len(kept)} hit(s) linked to this test" + (f"; {fp} marked false positive by a person, left out"
                                                         if fp else "") + "."]
    for h in kept[:PROMPT_HITS]:
        checked = "CONFIRMED by a person" if h["verdict"] == "confirmed" else "not checked by a person yet"
        out.append(f"- Nuclei {h['rule_id']} {h['name']} [severity {h['severity']}] on {h['url']}"
                   + (f", matcher {h['matcher']}" if h["matcher"] else "")
                   + (f", extracted: {h['extracted']}" if h["extracted"] else "") + f"; {checked}")
    if len(kept) > PROMPT_HITS:
        out.append(f"- ... {len(kept) - PROMPT_HITS} more hit(s): Scanners > Nuclei")
    return out
