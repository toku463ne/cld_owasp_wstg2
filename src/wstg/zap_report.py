"""ZAP report import, alert verdicts and alertFilter entries.

A ZAP JSON report (traditional-json or traditional-json-plus) is kept as a version of the
`zap-report` manual evidence, and its alert instances (rule, URL, parameter) are indexed
per target and tag. On import:

  - each alert's WSTG tags (WSTG-v42-INPV-05) link it to that WSTG test, which then shows
    "ZAP" with its alerts (a ZAP alert is evidence for the judge, never a pass by itself);
  - with the response bodies of the -plus template, every response is checked against
    the approved plan's logged-in / logged-out markers, and a report where many answers
    look logged out gets a warning (the scan probably lost its session).

A person decides each alert (confirmed / false positive). The AI may only fill a draft
column (zap_ai.py). A filter is made by a person from a false-positive alert: one rule id,
one URL regex and one parameter. A broad regex is refused (it must start with `^`, a
literal in-scope origin and `/`, then at least three literal path characters or one exact path, with no
alternation). Each filter has a review date; once past it the filter drops out of the
next plan until someone extends it. The page shows how many instances of the latest
report each filter matches (what it would remove).
"""
from __future__ import annotations

import html
import json
import re
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import tags as tagmod
from . import targets as tmod

EVIDENCE_ID = "zap-report"
MAX_INSTANCES = 5000
FILTER_REVIEW_DAYS = 90
FILTER_MAX_DAYS = 365
LOGGED_OUT_WARN = 0.30        # share of checked responses that look logged out
LOGGED_OUT_MIN = 5            # ... among at least this many
VERDICTS = ("-", "confirmed", "false-positive")
_WSTG_TAG_RE = re.compile(r"WSTG-v\d+-([A-Z]{4})-(\d{2})")
_RISKS = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
_CONFS = {"0": "False Positive", "1": "Low", "2": "Medium", "3": "High", "4": "Confirmed"}


class ZapReportError(Exception):
    pass


# ---- parsing ---------------------------------------------------------------------------

def _cut(v, n: int = 300) -> str:
    s = "" if v is None else str(v)
    return s if len(s) <= n else s[:n - 3] + "..."


def _wstg(tags) -> list[str]:
    keys = []
    if isinstance(tags, dict):
        keys = list(tags)
    elif isinstance(tags, list):
        keys = [str((x or {}).get("tag", "")) if isinstance(x, dict) else str(x) for x in tags]
    out = []
    for k in keys:
        m = _WSTG_TAG_RE.search(k)
        if m:
            tid = f"WSTG-{m.group(1)}-{m.group(2)}"
            if tid not in out:
                out.append(tid)
    return out


_TAG_RE = re.compile(r"<[^>]+>")
_SECRET_HDR_RE = re.compile(r"(?im)^(?:cookie|authorization|proxy-authorization)[ \t]*:[^\n]*\n?")
SNIPPET = 240                   # characters kept on each side of the evidence
MAX_REQUEST = 16 * 1024


def _text(v) -> str:
    """ZAP's HTML-ish rule text (<p>..</p>) as plain text."""
    s = _TAG_RE.sub("\n", str(v or ""))
    s = html.unescape(s)
    return "\n".join(x.strip() for x in s.splitlines() if x.strip())


def mask_request(head: str, body: str) -> str:
    """The request ZAP sent with its Cookie / Authorization headers removed (never stored:
    the session is the person's; Replay adds it back from its Cookies box), cut."""
    head = _SECRET_HDR_RE.sub("", head.replace("\r\n", "\n").rstrip("\n") + "\n").rstrip("\n")
    raw = head + "\n\n" + (body or "") if head else ""
    return raw if len(raw) <= MAX_REQUEST else raw[:MAX_REQUEST] + "\n... (cut)"


def snippet(body: str, evidence: str, attack: str = "") -> str:
    """The response around where the evidence (else the attack) landed, or ""."""
    for needle in (evidence, attack):
        if needle and len(needle) >= 3:
            at = body.find(needle)
            if at >= 0:
                a, b = max(0, at - SNIPPET), min(len(body), at + len(needle) + SNIPPET)
                return ("..." if a else "") + body[a:b] + ("..." if b < len(body) else "")
    return ""


# ---- session values out of a stored report ----------------------------------------------
# ZAP writes each request as it sent it: the replacer's Cookie header (a person's session) or
# the scan user's Authorization is in a json-plus / html-plus report. They are removed before
# a report is stored (the run, an upload) and by `wstg zap-scrub` from reports stored before.
# Set-Cookie (the server's answer) is kept: the cookie-flag alerts are judged on it.

SCRUBBED = "[removed by wstg]"
_HTML_HDR_RE = re.compile(r"(?i)((?:^|[\n>])[ \t]*(?:cookie|authorization|proxy-authorization)[ \t]*:)"
                          r"(?![ \t]*\[removed by wstg\])[^\r\n<]*")
_TEXT_SUFFIXES = (".html", ".htm", ".md", ".txt", ".xml")


def _drop_secret_headers(head: str) -> tuple[str, int]:
    n = len(_SECRET_HDR_RE.findall(head))
    return (_SECRET_HDR_RE.sub("", head) if n else head), n


def _replace_secrets(text: str, secrets) -> tuple[str, int]:
    n = 0
    for v in secrets or ():
        if v and v in text:
            n += text.count(v)
            text = text.replace(v, SCRUBBED)
    return text, n


def scrub_report_json(data: bytes, secrets=()) -> tuple[bytes, int]:
    """A JSON report with the request headers' Cookie / Authorization lines removed and any
    known secret value replaced. (bytes, how many removed); the bytes unchanged when 0."""
    doc = json.loads(data.decode("utf-8", "replace"))
    count = 0

    def walk(x):
        nonlocal count
        if isinstance(x, dict):
            for k, v in x.items():
                if isinstance(v, str):
                    if k == "request-header":
                        v, n = _drop_secret_headers(v)
                        count += n
                    v, n = _replace_secrets(v, secrets)
                    count += n
                    x[k] = v
                else:
                    walk(v)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                if isinstance(v, str):
                    x[i], n = _replace_secrets(v, secrets)
                    count += n
                else:
                    walk(v)
    walk(doc)
    return (json.dumps(doc, ensure_ascii=False).encode("utf-8") if count else data), count


def scrub_text(text: str, secrets=()) -> tuple[str, int]:
    """An HTML / text report: Cookie / Authorization header values replaced, secrets too."""
    n = len(_HTML_HDR_RE.findall(text))
    text = _HTML_HDR_RE.sub(lambda m: f"{m.group(1)} {SCRUBBED}", text)
    text, k = _replace_secrets(text, secrets)
    return text, n + k


def scrub_file(path, secrets=()) -> int:
    """Scrub one report file in place (written to a temp file, then renamed). How many removed."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = path.read_bytes()
        try:
            new, n = scrub_report_json(data, secrets)
        except ValueError:
            return 0
    elif suffix in _TEXT_SUFFIXES:
        text, n = scrub_text(path.read_text(encoding="utf-8", errors="replace"), secrets)
        new = text.encode("utf-8")
    else:
        return 0
    if n:
        tmp = path.with_name(path.name + ".scrub-tmp")
        tmp.write_bytes(new)
        tmp.replace(path)
    return n


def scrub_tree(root, secrets=()) -> dict[str, int]:
    """Scrub every report file under `root`. {relative path: removed} of the files changed."""
    root = Path(root)
    out = {}
    if root.is_dir():
        for p in sorted(root.rglob("*")):
            if p.is_file() and not p.is_symlink():
                n = scrub_file(p, secrets)
                if n:
                    out[str(p.relative_to(root))] = n
    return out


def parse(data: bytes) -> dict:
    """{"generated", "program", "instances": [...], "truncated": bool}. Each instance:
    rule_id, name, risk, confidence, method, url, param, attack, evidence, wstg [ids],
    status (int|None), location, body (response body text, "" when not in the report)."""
    try:
        doc = json.loads(data.decode("utf-8", "replace"))
    except ValueError as e:
        raise ZapReportError(f"not a JSON file: {e}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("site"), list):
        raise ZapReportError("not a ZAP JSON report (no 'site' list): export it with the "
                             "traditional-json or traditional-json-plus template")
    out, truncated, rules = [], False, {}
    for site in doc["site"]:
        for a in (site or {}).get("alerts") or []:
            riskdesc = str(a.get("riskdesc") or "")
            m = re.match(r"\s*(\w+)\s*\((.*)\)", riskdesc)
            risk = m.group(1) if m else _RISKS.get(str(a.get("riskcode", "")), "")
            conf = m.group(2) if m else _CONFS.get(str(a.get("confidence", "")), "")
            rid = str(a.get("pluginid") or a.get("alertRef") or "").split("-")[0]
            wstg = _wstg(a.get("tags"))
            rules.setdefault(rid, {"rule_id": rid, "name": _cut(a.get("name") or a.get("alert"), 200),
                                   "description": _text(a.get("desc")), "solution": _text(a.get("solution")),
                                   "reference": "\n".join(re.findall(r"https?://[^\s<>\"']+",
                                                                     str(a.get("reference") or ""))),
                                   "cwe": str(a.get("cweid") or "") if str(a.get("cweid") or "") not in
                                   ("", "-1", "0") else "",
                                   "otherinfo": _cut(_text(a.get("otherinfo")), 2000)})
            for inst in a.get("instances") or []:
                if len(out) >= MAX_INSTANCES:
                    truncated = True
                    break
                head = str(inst.get("response-header") or "")
                sm = re.match(r"HTTP/\S+\s+(\d{3})", head)
                loc = re.search(r"(?im)^location:\s*(\S+)", head)
                out.append({
                    "rule_id": rid, "name": _cut(a.get("name") or a.get("alert"), 200),
                    "risk": risk, "confidence": conf,
                    "method": str(inst.get("method") or ""), "url": str(inst.get("uri") or ""),
                    "param": _cut(inst.get("param"), 200), "attack": _cut(inst.get("attack")),
                    "evidence": _cut(inst.get("evidence")), "wstg": wstg,
                    "status": int(sm.group(1)) if sm else None, "location": loc.group(1) if loc else "",
                    "body": str(inst.get("response-body") or ""),
                    "has_response": bool(head or inst.get("response-body")),
                    "otherinfo": _cut(_text(inst.get("otherinfo")), 2000),
                    "snippet": snippet(str(inst.get("response-body") or ""), str(inst.get("evidence") or ""),
                                       str(inst.get("attack") or "")),
                    "request": mask_request(str(inst.get("request-header") or ""),
                                            str(inst.get("request-body") or "")),
                })
    return {"generated": str(doc.get("@generated") or doc.get("created") or ""),
            "program": f"{doc.get('@programName', '')} {doc.get('@version', '')}".strip(),
            "instances": out, "truncated": truncated, "rules": list(rules.values())}


def login_state(instances: list[dict], markers: dict) -> tuple[int, int]:
    """Mark each instance logged_out (in place). Returns (checked, logged out).

    markers: {"logged_in": str, "logged_out": str, "login_page": url, "fixed_in": [str]}.
    Logged out = a redirect to the login page, or a body with the logged-out marker and no
    logged-in sign (the logged-in marker or a fixed one: Logout, My account ...). A body with a
    logged-in sign is checked and logged in. A body with neither is not checked: the absence
    of one marker says nothing - a partial (AJAX / XSL) answer, a public page, an error page
    for ZAP's payload or a script has no header to show it (seen on a real scan: 93 of 100
    "logged out" while the session stayed alive)."""
    li, lo = markers.get("logged_in") or "", markers.get("logged_out") or ""
    ins = [m for m in [li, *(markers.get("fixed_in") or [])] if m]
    page = urlsplit(markers.get("login_page") or "").path
    checked = bad = 0
    for i in instances:
        i["logged_out"] = False
        if not i.get("has_response"):
            continue
        body, out = i.get("body") or "", None
        shows_in = bool(body) and any(m in body for m in ins)
        if i.get("status") and 300 <= i["status"] < 400 and page and page != "/" and \
                urlsplit(i.get("location") or "").path == page:
            out = True
        elif body and lo and lo in body and not shows_in:
            out = True
        elif shows_in:
            out = False
        if out is None:
            continue
        checked += 1
        if out:
            bad += 1
            i["logged_out"] = True
    return checked, bad


# ---- import ----------------------------------------------------------------------------

def _markers(db: dbmod.Database, t: tmod.Target) -> dict:
    from . import zapgen
    r = zapgen.current(db, t, "approved")
    if not r:
        return {}
    a = r["plan"]["draft"]["auth"]
    fixed = zapgen.load_tables()["exclude"].get("logged_in_markers") or []
    return {"logged_in": a.get("logged_in_marker", ""), "logged_out": a.get("logged_out_marker", ""),
            "fixed_in": fixed,
            "login_page": a.get("loginPageUrl", ""), "method": a.get("method", "")}


def import_report(db: dbmod.Database, store: evmod.Store, cat: catmod.Catalog, t: tmod.Target,
                  data: bytes, filename: str, actor: str) -> dict:
    """A report uploaded by hand: stored as a new version of zap-report, then indexed."""
    rep = parse(data)                              # refuse a file that is not a report before storing it
    data = scrub_report_json(data)[0]              # no session header in the stored copy
    v = store.add_file(t, EVIDENCE_ID, data, filename or "zap-report.json",
                       f"ZAP report {rep['program']} {rep['generated']}".strip(), actor)
    return index_report(db, cat, t, data, filename, v.version, actor, parsed=rep)


def index_report(db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, data: bytes, filename: str,
                 version: int, actor: str, *, parsed: dict | None = None, job: int | None = None) -> dict:
    """Index a report already stored as zap-report `version`: alerts, WSTG links, the
    login-state check. Used by the upload and by a ZAP run of the worker (zap_run.py)."""
    rep = parsed or parse(data)
    known = set(cat.tests)
    for i in rep["instances"]:
        i["wstg"] = [x for x in i["wstg"] if x in known]
    warnings = []
    if rep["truncated"]:
        warnings.append(f"only the first {MAX_INSTANCES} alert instances were indexed")
    markers = _markers(db, t)
    checked = bad = 0
    if not any(i["has_response"] for i in rep["instances"]):
        warnings.append("the report has no responses (use the traditional-json-plus template): the login "
                        "state of the scan could not be checked")
    elif markers.get("method") in (None, "", "none"):
        warnings.append("no approved plan with a login for this tag: the login state of the scan was not checked")
    else:
        checked, bad = login_state(rep["instances"], markers)
        if checked >= LOGGED_OUT_MIN and bad / checked >= LOGGED_OUT_WARN:
            warnings.append(f"{bad} of {checked} checked responses look logged out: the scan probably lost its "
                            "session, so the authenticated pages were not tested; check the verification "
                            "markers and the session handling, then run it again")
        elif not checked:
            warnings.append("no response could be checked against the login markers")
    tag_id = tagmod.selected_id(db, t)
    now = dbmod.utcnow()
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT INTO zap_reports (target_id, tag_id, evidence_ver, file_name, generated, instances, checked, "
            "logged_out, warnings, imported_at, imported_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (t.id, tag_id, version, evmod.safe_name(filename or "zap-report.json"), rep["generated"],
             len(rep["instances"]), checked, bad, json.dumps(warnings), now, actor))
        rid = cur.lastrowid
        conn.executemany(
            "INSERT INTO zap_alerts (report_id, target_id, tag_id, rule_id, name, risk, confidence, method, url, "
            "param, attack, evidence, wstg, logged_out, otherinfo, snippet, request) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(rid, t.id, tag_id, i["rule_id"], i["name"], i["risk"], i["confidence"], i["method"], i["url"],
              i["param"], i["attack"], i["evidence"], " ".join(i["wstg"]), int(i.get("logged_out", False)),
              i.get("otherinfo", ""), i.get("snippet", ""), i.get("request", ""))
             for i in rep["instances"]])
        conn.executemany(
            "INSERT OR IGNORE INTO zap_rules (report_id, rule_id, name, description, solution, reference, cwe, "
            "otherinfo) VALUES (?,?,?,?,?,?,?,?)",
            [(rid, r["rule_id"], r["name"], r["description"], r["solution"], r["reference"], r["cwe"],
              r["otherinfo"]) for r in rep.get("rules") or []])
        db.audit(conn, actor, "zap.report.import", target=t.name, report=rid, instances=len(rep["instances"]),
                 evidence_version=version, job=job)
    return report(db, t, rid)


def report(db: dbmod.Database, t: tmod.Target, report_id: int) -> dict | None:
    r = db.one("SELECT * FROM zap_reports WHERE id = ? AND target_id = ?", (report_id, t.id))
    if r:
        r["warnings"] = json.loads(r["warnings"] or "[]")
    return r


def latest_report(db: dbmod.Database, t: tmod.Target, tag_id: int | None = None) -> dict | None:
    tag_id = tagmod.selected_id(db, t) if tag_id is None else tag_id
    r = db.one("SELECT id FROM zap_reports WHERE target_id = ? AND tag_id = ? ORDER BY id DESC LIMIT 1",
               (t.id, tag_id))
    return report(db, t, r["id"]) if r else None


_RISK_ORDER = "CASE risk WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 WHEN 'Low' THEN 2 ELSE 3 END"


# ---- WSTG links: ZAP's own tags + catalog/zap/wstg.yaml -------------------------------

WSTG_MAP = catmod.CATALOG_DIR / "zap" / "wstg.yaml"
_LINK_RE = re.compile(r"(WSTG-[A-Z]{4}-\d{2})(?:#(\d+))?")
_map_cache: dict = {}


def load_map(path: Path | None = None) -> list[dict]:
    """The rules of catalog/zap/wstg.yaml, read again when the file changes."""
    import yaml
    path = path or WSTG_MAP
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return []
    hit = _map_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    doc = yaml.safe_load(path.read_text()) or {}
    rules_ = []
    for r in doc.get("rules") or []:
        rules_.append({"ids": {str(x) for x in r.get("ids") or []},
                       "name": re.compile(r["name"]) if r.get("name") else None,
                       "wstg": [str(x) for x in r.get("wstg") or []]})
    _map_cache[path] = (mtime, rules_)
    return rules_


def check_map(cat: catmod.Catalog, path: Path | None = None) -> list[str]:
    """Problems of the WSTG map (for catalog tests): unknown tests, steps out of range."""
    import yaml
    doc = yaml.safe_load((path or WSTG_MAP).read_text()) or {}
    probs = []
    for i, r in enumerate(doc.get("rules") or []):
        if not (r.get("ids") or r.get("name")):
            probs.append(f"rule {i}: needs ids or name")
        if r.get("name"):
            try:
                re.compile(r["name"])
            except re.error as e:
                probs.append(f"rule {i}: name is not a regular expression: {e}")
        if not r.get("wstg"):
            probs.append(f"rule {i}: no WSTG test")
        for x in r.get("wstg") or []:
            m = _LINK_RE.fullmatch(str(x))
            if not m:
                probs.append(f"rule {i}: {x!r} is not WSTG-XXXX-NN or WSTG-XXXX-NN#STEP")
                continue
            sc = cat.scenarios.get(m.group(1))
            if m.group(1) not in cat.tests or not sc:
                probs.append(f"rule {i}: unknown WSTG test {m.group(1)}")
            elif m.group(2) and not 1 <= int(m.group(2)) <= len(sc.steps):
                probs.append(f"rule {i}: {m.group(1)} has no step {m.group(2)}")
    return probs


def links(rule_id: str, name: str, tagged: list[str], rules_: list[dict] | None = None) -> dict[str, list[int]]:
    """{WSTG id: [steps]} of an alert: the tests of its WSTG tags (no step) plus those of
    every map rule that matches its rule id or name."""
    out: dict[str, list[int]] = {x: [] for x in tagged}
    for r in load_map() if rules_ is None else rules_:
        if rule_id in r["ids"] or (r["name"] and r["name"].search(name or "")):
            for x in r["wstg"]:
                m = _LINK_RE.fullmatch(x)
                if not m:
                    continue
                steps = out.setdefault(m.group(1), [])
                if m.group(2) and int(m.group(2)) not in steps:
                    steps.append(int(m.group(2)))
    return out


def _linked(r: dict, rules_: list[dict]) -> dict:
    r["wstg_tags"] = r["wstg"].split() if isinstance(r["wstg"], str) else list(r["wstg"])
    r["links"] = links(r["rule_id"], r["name"], r["wstg_tags"], rules_)
    r["wstg"] = list(r["links"])
    return r


def alerts(db: dbmod.Database, report_id: int, test_id: str | None = None) -> list[dict]:
    """The alerts of a report, riskiest first. `wstg` = every linked test (its tags and the
    map), `links` = {test: [steps]}; with `test_id`, only the alerts linked to that test."""
    rows = db.query(f"SELECT * FROM zap_alerts WHERE report_id = ? ORDER BY {_RISK_ORDER}, rule_id, url, param, id",
                    (report_id,))
    rules_ = load_map()
    for r in rows:
        _linked(r, rules_)
    if test_id:
        rows = [r for r in rows if test_id in r["links"]]
    return rows


def for_step(rows: list[dict], test_id: str, step: int) -> list[dict]:
    """The alerts (of `alerts(..., test_id)`) the map puts at that step of the test."""
    return [a for a in rows if step in a["links"].get(test_id, [])]


def step_counts(rows: list[dict], test_id: str) -> dict[int, int]:
    """{step: alert instances} of the alerts linked to `test_id`, left out: false positives."""
    out: dict[int, int] = {}
    for a in rows:
        if a["verdict"] == "false-positive":
            continue
        for s in a["links"].get(test_id, []):
            out[s] = out.get(s, 0) + 1
    return out


def by_test(db: dbmod.Database, t: tmod.Target) -> dict[str, dict]:
    """{WSTG id: {"alerts", "open", "false_positive", "report"}} from the latest report of the tag."""
    rep = latest_report(db, t)
    if not rep:
        return {}
    out: dict[str, dict] = {}
    for a in alerts(db, rep["id"]):
        for tid in a["wstg"]:
            d = out.setdefault(tid, {"alerts": 0, "open": 0, "false_positive": 0, "report": rep})
            d["alerts"] += 1
            if a["verdict"] == "false-positive":
                d["false_positive"] += 1
            else:
                d["open"] += 1
    return out


def alert(db: dbmod.Database, t: tmod.Target, alert_id: int) -> dict:
    r = db.one("SELECT * FROM zap_alerts WHERE id = ? AND target_id = ? AND tag_id = ?",
               (alert_id, t.id, tagmod.selected_id(db, t)))
    if not r:
        raise ZapReportError("no such alert under the selected tag")
    return _linked(r, load_map())


def set_verdict(db: dbmod.Database, t: tmod.Target, alert_id: int, verdict: str, actor: str) -> None:
    if verdict not in VERDICTS:
        raise ZapReportError(f"verdict must be one of {', '.join(VERDICTS)}")
    a = alert(db, t, alert_id)
    with db.tx() as conn:
        conn.execute("UPDATE zap_alerts SET verdict = ?, verdict_by = ?, verdict_at = ? WHERE id = ?",
                     (verdict, actor, dbmod.utcnow(), a["id"]))
        db.audit(conn, actor, "zap.alert.verdict", target=t.name, alert=a["id"], rule=a["rule_id"], verdict=verdict)


def set_verdicts(db: dbmod.Database, t: tmod.Target, alert_ids: list[int], verdict: str, actor: str) -> int:
    """One verdict for several alerts (a group of one rule on one request). Returns how many."""
    for aid in alert_ids:
        set_verdict(db, t, aid, verdict, actor)
    return len(alert_ids)


def scrub_stored(cfg, db: dbmod.Database, t: tmod.Target, actor: str, *, dry_run: bool = False) -> dict:
    """Remove the session headers from the reports stored before scrubbing existed: every
    zap-report version and the open campaigns' part reports. A version's meta.json gets the
    new hash and size of a changed file and a "scrubbed" note. {path: removed}."""
    root = tmod.evidence_dir(cfg, t.name)
    found: dict[str, int] = {}
    for vdir in sorted((root / EVIDENCE_ID).glob("v[0-9]*")):
        if not vdir.is_dir() or vdir.is_symlink():
            continue
        changed = {}
        for p in sorted(x for x in vdir.rglob("*") if x.is_file() and not x.is_symlink() and x.name != "meta.json"):
            n = _count_or_scrub(p, dry_run)
            if n:
                changed[str(p.relative_to(vdir))] = n
        if changed and not dry_run:
            meta_p = vdir / "meta.json"
            meta = json.loads(meta_p.read_text())
            for it in meta.get("items") or []:
                if it.get("file") in changed:
                    f = vdir / it["file"]
                    it["sha256"], it["size"] = evmod._sha256(f), f.stat().st_size
            meta["scrubbed"] = {"at": dbmod.utcnow(), "by": actor, "removed": sum(changed.values()),
                                "what": "Cookie / Authorization request headers"}
            tmp = meta_p.with_name("meta.json.tmp")
            tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False))
            tmp.replace(meta_p)
        found.update({f"{EVIDENCE_ID}/{vdir.name}/{k}": v for k, v in changed.items()})
    run = root / "_zap-run"
    for p in sorted(x for x in run.rglob("*") if x.is_file() and not x.is_symlink()) if run.is_dir() else []:
        if p.suffix.lower() in (".json", *_TEXT_SUFFIXES) and "-reports" in str(p.relative_to(run)):
            n = _count_or_scrub(p, dry_run)
            if n:
                found[str(p.relative_to(root))] = n
    if found and not dry_run:
        with db.tx() as conn:
            db.audit(conn, actor, "zap.report.scrub", target=t.name, files=len(found), removed=sum(found.values()))
    return found


def _count_or_scrub(p: Path, dry_run: bool) -> int:
    if not dry_run:
        return scrub_file(p)
    suffix = p.suffix.lower()
    try:
        if suffix == ".json":
            return scrub_report_json(p.read_bytes())[1]
        if suffix in _TEXT_SUFFIXES:
            return scrub_text(p.read_text(encoding="utf-8", errors="replace"))[1]
    except ValueError:
        pass
    return 0


# ---- reading the alerts ----------------------------------------------------------------

HIDE = {"info": "Informational", "decided": "with a verdict", "logged_out": "logged out"}


def rules(db: dbmod.Database, report_id: int) -> dict[str, dict]:
    return {r["rule_id"]: r for r in db.query("SELECT * FROM zap_rules WHERE report_id = ?", (report_id,))}


def visible(rows: list[dict], hide: set[str]) -> list[dict]:
    """The alerts left when `hide` (keys of HIDE) are left out."""
    return [a for a in rows if not ("info" in hide and a["risk"] in ("Informational", "")
                                    or "decided" in hide and a["verdict"] != "-"
                                    or "logged_out" in hide and a["logged_out"])]


def groups(rows: list[dict]) -> list[dict]:
    """The alerts of one rule on one request (method + URL) as one group, in the order of
    `rows` (riskiest first): ZAP reports each parameter apart, the issue is usually one."""
    out: dict[tuple, dict] = {}
    for a in rows:
        k = (a["rule_id"], a["method"], a["url"])
        g = out.get(k)
        if not g:
            g = out[k] = {"id": a["id"], "rule_id": a["rule_id"], "name": a["name"], "risk": a["risk"],
                          "confidence": a["confidence"], "method": a["method"], "url": a["url"],
                          "alerts": [], "params": [], "wstg": [], "verdicts": set(), "ai": set(),
                          "logged_out": 0}
        g["alerts"].append(a)
        if a["param"] and a["param"] not in g["params"]:
            g["params"].append(a["param"])
        g["wstg"] += [w for w in a["wstg"] if w not in g["wstg"]]
        g["verdicts"].add(a["verdict"])
        if a.get("ai_verdict"):
            g["ai"].add(a["ai_verdict"])
        g["logged_out"] += int(bool(a["logged_out"]))
    for g in out.values():
        g["verdict"] = next(iter(g["verdicts"])) if len(g["verdicts"]) == 1 else "mixed"
        g["ids"] = [a["id"] for a in g["alerts"]]
    return list(out.values())


def finding_draft(db: dbmod.Database, t: tmod.Target, alert_id: int) -> dict:
    """Finding fields filled from a ZAP alert and the other alerts of its rule on the same
    request: a draft for the person, who checks it, writes the impact and scores it."""
    a = alert(db, t, alert_id)
    rule = rules(db, a["report_id"]).get(a["rule_id"]) or {}
    same = [x for x in alerts(db, a["report_id"])
            if (x["rule_id"], x["method"], x["url"]) == (a["rule_id"], a["method"], a["url"])]
    params = [x["param"] for x in same if x["param"]]
    path = urlsplit(a["url"]).path or "/"
    title = f"{a['name']} in {a['method']} {path}"
    summary = (f"ZAP rule {a['rule_id']} ({a['name']}, risk {a['risk']}, confidence {a['confidence']}) "
               f"reported {len(same)} instance(s) on {a['method']} {a['url']}"
               + (f", parameter(s): {', '.join(params)}" if params else "") + ".")
    if rule.get("description"):
        summary += "\n\n" + rule["description"]
    if rule.get("solution"):
        summary += "\n\nZAP's suggested solution: " + rule["solution"]
    steps = []
    for n, x in enumerate(same, 1):
        line = f"{n}. Send {x['method']} {x['url']}"
        if x["param"]:
            line += f" with `{x['param']}` set to `{x['attack'] or '(the attack value)'}`"
        line += "."
        if x["evidence"]:
            line += f" The response contains `{x['evidence']}`."
        steps.append(line)
    repro = "\n".join(steps) + (f"\n\nResponse around the evidence (first instance):\n{same[0]['snippet']}"
                                if same and same[0].get("snippet") else "")
    repro += f"\n\nSource: ZAP report #{a['report_id']}, alert {a['id']}. Confirm it by hand (Tools > Replay) " \
             "before scoring it."
    return {"title": title[:200], "status": "open", "summary": summary, "reproduction": repro,
            "impact": "", "cvss_vector": "", "cvss_rationale": ""}


# ---- filters ---------------------------------------------------------------------------

def suggested_regex(url: str) -> str:
    """The narrowest useful filter URL: this path exactly, any query."""
    sp = urlsplit(url)
    return "^" + re.escape(f"{sp.scheme}://{sp.netloc}") + re.escape(sp.path or "/") + r"(\?.*)?$"


_PREFIX_RE = re.compile(r"^\^(https?\??)://((?:[A-Za-z0-9-]|\\\.|\\-)+)((?::\d+)?)/")
_LITERAL = re.compile(r"[A-Za-z0-9_~%/=&;,:@!'-]|\\[^A-Za-z0-9]")


def _unescape(host: str) -> str:
    return host.replace("\\.", ".").replace("\\-", "-")


def host_allowed(host: str, scope: tmod.Scope) -> bool:
    host = host.lower()
    for h in scope.allowed_hosts:
        if h.startswith("*.") and host.endswith(h[1:]) and host != h[2:]:
            return True
        if host == h:
            return True
    return False


def check_filter(rule_id: str, url_regex: str, param: str, scope: tmod.Scope) -> list[str]:
    """Problems of a filter (empty = accepted)."""
    probs = []
    if not re.fullmatch(r"\d{1,6}", rule_id or ""):
        probs.append("the rule id must be a ZAP rule number")
    try:
        re.compile(url_regex)
    except re.error as e:
        return probs + [f"the URL regex does not compile: {e}"]
    m = _PREFIX_RE.match(url_regex or "")
    if not m:
        return probs + ["the URL regex must start with ^, the scheme, a literal host name (dots escaped) and '/'"]
    if not host_allowed(_unescape(m.group(2)), scope):
        probs.append(f"the host {_unescape(m.group(2))} is not in the scope record")
    rest = url_regex[m.end():]
    if re.search(r"(?<!\\)\|", url_regex):
        probs.append("the URL regex must not use alternation (|)")
    lit = 0
    while rest:
        lm = _LITERAL.match(rest)
        if not lm:
            break
        lit += 1
        rest = rest[lm.end():]
    exact = rest in ("$", r"(\?.*)?$")         # one path exactly (any query): narrow whatever its length
    if lit < 3 and not exact:
        probs.append("the URL regex is too broad: put at least three literal path characters after the host")
    if param and (len(param) > 200 or re.search(r"[\r\n]", param)):
        probs.append("the parameter must be one line of at most 200 characters")
    return probs


def _review_date(review_by: str) -> str:
    today = date.today()
    if not review_by:
        return (today + timedelta(days=FILTER_REVIEW_DAYS)).isoformat()
    try:
        d = date.fromisoformat(review_by)
    except ValueError:
        raise ZapReportError("the review date must be YYYY-MM-DD") from None
    if d < today or d > today + timedelta(days=FILTER_MAX_DAYS):
        raise ZapReportError(f"the review date must be between today and {FILTER_MAX_DAYS} days from now")
    return d.isoformat()


def add_filter(db: dbmod.Database, t: tmod.Target, *, rule_id: str, url_regex: str, param: str, reason: str,
               review_by: str, actor: str, alert_id: int | None = None) -> int:
    """A filter made by a person. With alert_id, that alert must be a false positive under
    the selected tag and the filter must match it."""
    rule_id, url_regex, param = (rule_id or "").strip(), (url_regex or "").strip(), (param or "").strip()
    probs = check_filter(rule_id, url_regex, param, tmod.get_scope(db, t))
    if probs:
        raise ZapReportError("; ".join(probs))
    if alert_id is not None:
        a = alert(db, t, alert_id)
        if a["verdict"] != "false-positive":
            raise ZapReportError("mark the alert as a false positive first")
        if not matches({"rule_id": rule_id, "url_regex": url_regex, "param": param}, a):
            raise ZapReportError("the filter does not match the alert it is made from")
    if not (reason or "").strip():
        raise ZapReportError("give the reason it is a false positive")
    review = _review_date(review_by)
    tag_id = tagmod.selected_id(db, t)
    with db.tx() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO zap_filters (target_id, tag_id, rule_id, url_regex, param, reason, review_by, created_at, "
                "created_by) VALUES (?,?,?,?,?,?,?,?,?)",
                (t.id, tag_id, rule_id, url_regex, param, reason.strip()[:500], review, dbmod.utcnow(), actor))
        except Exception as e:      # sqlite3.IntegrityError: the same filter exists
            raise ZapReportError("this filter exists already") from e
        db.audit(conn, actor, "zap.filter.add", target=t.name, filter=cur.lastrowid, rule=rule_id,
                 url=url_regex, param=param, review_by=review)
    return cur.lastrowid


def _filter_row(db: dbmod.Database, t: tmod.Target, filter_id: int) -> dict:
    r = db.one("SELECT * FROM zap_filters WHERE id = ? AND target_id = ? AND tag_id = ?",
               (filter_id, t.id, tagmod.selected_id(db, t)))
    if not r:
        raise ZapReportError("no such filter under the selected tag")
    return r


def extend_filter(db: dbmod.Database, t: tmod.Target, filter_id: int, review_by: str, actor: str) -> None:
    r = _filter_row(db, t, filter_id)
    review = _review_date(review_by)
    with db.tx() as conn:
        conn.execute("UPDATE zap_filters SET review_by = ?, active = 1 WHERE id = ?", (review, r["id"]))
        db.audit(conn, actor, "zap.filter.review", target=t.name, filter=r["id"], review_by=review)


def disable_filter(db: dbmod.Database, t: tmod.Target, filter_id: int, actor: str) -> None:
    r = _filter_row(db, t, filter_id)
    with db.tx() as conn:
        conn.execute("UPDATE zap_filters SET active = 0 WHERE id = ?", (r["id"],))
        db.audit(conn, actor, "zap.filter.disable", target=t.name, filter=r["id"])


def matches(f: dict, a: dict) -> bool:
    if str(f["rule_id"]) != str(a["rule_id"]):
        return False
    if f.get("param") and f["param"] != a.get("param", ""):
        return False
    try:
        return re.search(f["url_regex"], a.get("url", "")) is not None
    except re.error:
        return False


def filters(db: dbmod.Database, t: tmod.Target, tag_id: int | None = None) -> list[dict]:
    """Filters of the tag with `expired`, `in_plan` and `hits` (instances of the latest report
    the filter matches, i.e. what it removes)."""
    tag_id = tagmod.selected_id(db, t) if tag_id is None else tag_id
    rows = db.query("SELECT * FROM zap_filters WHERE target_id = ? AND tag_id = ? ORDER BY id", (t.id, tag_id))
    rep = latest_report(db, t, tag_id)
    al = alerts(db, rep["id"]) if rep else []
    today = date.today().isoformat()
    for f in rows:
        f["expired"] = f["review_by"] < today
        f["in_plan"] = bool(f["active"]) and not f["expired"]
        f["hits"] = sum(1 for a in al if matches(f, a))
    return rows


# ---- AI prompt -------------------------------------------------------------------------

PROMPT_GROUPS = 20          # alert groups (one rule on one request) quoted per test
PROMPT_PARAMS = 8


def prompt_lines(db: dbmod.Database, t: tmod.Target, test_id: str) -> list[str]:
    """The ZAP alerts linked to one test, for its AI prompt ([] when there are none): the
    latest report of the selected tag, alerts a person marked false positive left out, one
    entry per rule and request with what ZAP sent and saw."""
    rep = latest_report(db, t)
    if not rep:
        return []
    rows = alerts(db, rep["id"], test_id)
    kept = [a for a in rows if a["verdict"] != "false-positive"]
    if not kept:
        return []
    fp = len(rows) - len(kept)
    when = rep.get("generated") or rep.get("imported_at")
    out = [f"ZAP report #{rep['id']} ({when}, evidence zap-report v{rep['evidence_ver']}): {len(kept)} alert "
           f"instance(s) linked to this test" + (f"; {fp} marked false positive by a person, left out" if fp else "")
           + "."]
    out += [f"  REPORT WARNING: {w}" for w in rep["warnings"]]
    gs = groups(kept)
    for g in gs[:PROMPT_GROUPS]:
        a = g["alerts"][0]
        steps = sorted({s for x in g["alerts"] for s in x["links"].get(test_id, [])})
        params = g["params"][:PROMPT_PARAMS] + (["..."] if len(g["params"]) > PROMPT_PARAMS else [])
        checked = {"confirmed": "CONFIRMED by a person", "-": "not checked by a person yet",
                   "mixed": "partly confirmed by a person"}.get(g["verdict"], g["verdict"])
        out.append(f"- ZAP {g['rule_id']} {g['name']} [risk {g['risk']}, confidence {g['confidence']}] on "
                   f"{g['method']} {g['url']}" + (f", parameter(s): {', '.join(params)}" if params else "")
                   + (f" (step {', '.join(map(str, steps))})" if steps else "") + f"; {checked}")
        if g["logged_out"]:
            out.append(f"    {g['logged_out']} of {len(g['alerts'])} response(s) looked logged out")
        if a.get("attack"):
            out.append(f"    attack: {_cut(a['attack'], 200)}")
        if a.get("evidence"):
            out.append(f"    evidence: {_cut(a['evidence'], 200)}")
        if a.get("otherinfo"):
            out.append(f"    other info: {_cut(' '.join(a['otherinfo'].split()), 300)}")
        if a.get("snippet"):
            out.append("    response around the evidence: " + _cut(' '.join(a['snippet'].split()), 300))
    if len(gs) > PROMPT_GROUPS:
        out.append(f"- ... {len(gs) - PROMPT_GROUPS} more alert group(s): Scanners > ZAP")
    return out


# ---- attack surface for the active probes ------------------------------------------------

SURFACE_FILE = "zap-requests.json"   # in a zap-report version: the requests ZAP found (no headers)
SURFACE_MAX = 3000
SURFACE_BODY = 4096


def surface_from_har(entries: list[dict]) -> list[dict]:
    """The requests of ZAP's crawl (the HAR entries of a run in parts) as plain records for
    the probes: method, URL, content type, query, form / flat-JSON body. No header and no
    cookie is kept; one record per method, path and parameter names."""
    from urllib.parse import parse_qsl
    out, seen = [], set()
    for e in entries:
        req = (e or {}).get("request") or {}
        method, url = str(req.get("method") or "").upper(), str(req.get("url") or "")
        sp = urlsplit(url)
        if not method or sp.scheme not in ("http", "https"):
            continue
        post = req.get("postData") or {}
        ct = str(post.get("mimeType") or "").split(";")[0].strip()
        query = parse_qsl(sp.query, keep_blank_values=True)
        text = str(post.get("text") or "")
        form = [(str(p.get("name", "")), str(p.get("value", ""))) for p in post.get("params") or [] if p.get("name")]
        if not form and text and "x-www-form-urlencoded" in ct:
            form = parse_qsl(text, keep_blank_values=True)
        key = (method, sp.path, tuple(sorted(n for n, _ in query)), tuple(sorted(n for n, _ in form)))
        if key in seen:
            continue
        seen.add(key)
        rec = {"method": method, "url": url, "content_type": ct, "query": [list(x) for x in query],
               "form": [list(x) for x in form]}
        if not form and text and len(text) <= SURFACE_BODY:
            rec["body"] = text
        out.append(rec)
        if len(out) >= SURFACE_MAX:
            break
    return out


def load_surface(folder: Path | None) -> list[dict]:
    """The requests ZAP saw, from a zap-report version folder ([] when there is none):
    zap-requests.json (a run in parts keeps ZAP's crawl there), else the alert instances
    of its report (GET requests with a query)."""
    from urllib.parse import parse_qsl
    if not folder or not Path(folder).is_dir():
        return []
    folder = Path(folder)
    f = folder / SURFACE_FILE
    if f.is_file():
        try:
            doc = json.loads(f.read_text())
            return [r for r in doc.get("requests") or [] if isinstance(r, dict) and r.get("url")]
        except (OSError, ValueError):
            return []
    reports = sorted(folder.glob("zap-parts-campaign-*.json")) or sorted(folder.glob("items/*.json")) \
        or sorted(folder.glob("reports/*.json"))
    out, seen = [], set()
    for rp in reports[:1]:
        try:
            doc = json.loads(rp.read_text(errors="replace"))
        except (OSError, ValueError):
            continue
        for site in doc.get("site") or []:
            for a in (site or {}).get("alerts") or []:
                for inst in a.get("instances") or []:
                    url, method = str(inst.get("uri") or ""), str(inst.get("method") or "").upper()
                    if method == "GET" and "?" in url and url not in seen:
                        seen.add(url)
                        out.append({"method": "GET", "url": url, "content_type": "", "form": [],
                                    "query": [list(x) for x in parse_qsl(urlsplit(url).query,
                                                                          keep_blank_values=True)]})
    return out[:SURFACE_MAX]
