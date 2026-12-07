"""ZAP run in parts, resumable (`wstg zap-run --parts`, Scanners > ZAP > Run in parts).

ZAP cannot resume an active scan, and a person's session cookie may live only ~20 minutes.
So a campaign scans the target in small containers and remembers what is done:

1. discovery - the approved plan's replacer, passiveScan-config, spider, spiderAjax and
   passiveScan-wait jobs, then an `export` job writing the crawled requests as a HAR to a
   folder in the RAM-backed runtime dir (the export holds ZAP's requests with the session
   cookie, so it never lands in the evidence: it is slimmed at once and deleted);
2. parts - the requests of the export plus the browser capture's (har-browse), kept when in
   the plan's includePaths and not in its excludePaths, the login request and any request
   with a password-like field left out, Cookie / Authorization / Set-Cookie headers dropped,
   deduplicated by method + path + parameter names, grouped by their first path segment
   into parts of at most WSTG_ZAP_PART_SIZE requests (`plan_parts`);
3. one container per part - the approved plan's replacer, passiveScan-config, an `import`
   job of the part's HAR (mounted read-only), passiveScan-wait, activeScan, alertFilter and
   report jobs.

Both plans are derived from the approved YAML mechanically (`derive`): jobs are only removed,
plus the fixed export / import job; env, context, scope and policy are unchanged, so the
approval still describes what runs. A run continues the open campaign of the approved plan
and skips the parts already done; a newly approved plan starts a new campaign. The part
files and part reports stay in <target>/_zap-run/campaign-N/ until the last part is done;
then one zap-report version holds them all with a merged report (`merge_reports`).
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import yaml

from . import db as dbmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config

IN_DIR, OUT_DIR = "/zap/in", "/zap/out"
EXPORT_FILE, PART_FILE = "discovered.har", "part.har"
DISCOVERY_JOBS = ("replacer", "passiveScan-config", "spider", "spiderAjax", "passiveScan-wait")
PART_HEAD_JOBS = ("replacer", "passiveScan-config")
PART_TAIL_JOBS = ("passiveScan-wait", "activeScan", "alertFilter", "report")
SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization"}
_SECRET_FIELD_RE = re.compile(r"(?i)pass|pwd|\bpin\b|^pin|secret|otp|token")
_TEXT_RE = re.compile(r"(?i)text/|json|xml|javascript|x-www-form-urlencoded")
BODY_CAP = 256 * 1024       # response text kept per request in a part file (passive scan reads it)


class ZapPartsError(Exception):
    pass


# ---- the two plans ---------------------------------------------------------------------

def derive(plan_yaml: str) -> tuple[str, str]:
    """(discovery plan, part plan) from the approved plan's YAML."""
    try:
        doc = yaml.safe_load(plan_yaml)
    except yaml.YAMLError as e:
        raise ZapPartsError(f"the approved plan is not YAML: {e}") from None
    jobs = [j for j in (doc or {}).get("jobs") or [] if isinstance(j, dict)]
    ctxs = ((doc.get("env") or {}).get("contexts") or [{}])
    context = str(ctxs[0].get("name") or "target")
    types = [j.get("type") for j in jobs]
    if not {"spider", "spiderAjax"} & set(types):
        raise ZapPartsError("the approved plan has no spider job: nothing to split the scan by; run it in one go")
    if "activeScan" not in types:
        raise ZapPartsError("the approved plan has no activeScan job: run it in one go")
    if not any(j.get("type") == "report" and "json" in str((j.get("parameters") or {}).get("template", ""))
               for j in jobs):
        raise ZapPartsError("the approved plan has no JSON report job")
    head = "# Derived by wstg from the approved plan for a run in parts ({}): jobs removed, {} added.\n"
    disc = dict(doc, jobs=[j for j in jobs if j.get("type") in DISCOVERY_JOBS] + [
        {"type": "export", "parameters": {"context": context, "type": "har", "source": "history",
                                          "fileName": f"{OUT_DIR}/{EXPORT_FILE}"}}])
    part = dict(doc, jobs=[j for j in jobs if j.get("type") in PART_HEAD_JOBS]
                + [{"type": "import", "parameters": {"type": "har", "fileName": f"{IN_DIR}/{PART_FILE}"}}]
                + [j for j in jobs if j.get("type") in PART_TAIL_JOBS])
    dump = lambda d: yaml.safe_dump(d, sort_keys=False, allow_unicode=True, width=200)  # noqa: E731
    return (head.format("discovery", "an export of the crawled requests") + dump(disc),
            head.format("one part", "an import of the part's requests") + dump(part))


def scope_of(plan_yaml: str) -> tuple[list[str], list[str]]:
    """(includePaths, excludePaths) of the plan's context."""
    doc = yaml.safe_load(plan_yaml) or {}
    c = ((doc.get("env") or {}).get("contexts") or [{}])[0]
    return [str(x) for x in c.get("includePaths") or []], [str(x) for x in c.get("excludePaths") or []]


# ---- requests -> parts -----------------------------------------------------------------

def _rx(pattern: str, url: str) -> bool:
    try:
        return re.fullmatch(pattern, url) is not None
    except re.error:
        return False


def _field_names(req: dict) -> list[str]:
    pd = req.get("postData") or {}
    names = [str(p.get("name", "")) for p in pd.get("params") or []]
    text = str(pd.get("text") or "")
    if not names and text:
        mime = str(pd.get("mimeType", "")).lower()
        if "json" in mime:
            try:
                obj = json.loads(text)
                names = sorted(obj) if isinstance(obj, dict) else []
            except ValueError:
                pass
        elif "x-www-form-urlencoded" in mime:
            names = [k for k, _ in parse_qsl(text, keep_blank_values=True)]
    return names


def _slim_headers(hs) -> list[dict]:
    return [{"name": str(h.get("name", "")), "value": str(h.get("value", ""))} for h in hs or []
            if str(h.get("name", "")).lower() not in SECRET_HEADERS]


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def importable(entry: dict) -> bool:
    """ZAP's HAR import rebuilds each response's status line ("HTTP/1.1 200 OK") and fails the
    whole file on one it cannot match: an entry with no response (status 0 / -1: aborted,
    blocked or timed out) is left out."""
    try:
        return 100 <= int(((entry or {}).get("response") or {}).get("status") or 0) <= 599
    except (TypeError, ValueError):
        return False


def http_version(v) -> str:
    """ "HTTP/x.y" as ZAP's import expects it: h2 / h3 / lower case / empty normalised."""
    v = str(v or "").strip().upper()
    if v in ("H2", "HTTP/2.0"):
        return "HTTP/2"
    if v in ("H3", "HTTP/3.0"):
        return "HTTP/3"
    return v if re.fullmatch(r"HTTP/\d+(?:\.\d+)?", v) else "HTTP/1.1"


def slim(entry: dict) -> dict:
    """A HAR entry without session values: cookies and auth headers dropped, response text cut."""
    req, resp = entry.get("request") or {}, entry.get("response") or {}
    content = resp.get("content") or {}
    mime = str(content.get("mimeType") or "")
    text = str(content.get("text") or "") if _TEXT_RE.search(mime) and content.get("encoding") != "base64" else ""
    pd = req.get("postData")
    return {
        "startedDateTime": entry.get("startedDateTime") or "1970-01-01T00:00:00.000Z", "time": 0,
        "request": {"method": str(req.get("method") or "GET").upper(), "url": str(req.get("url") or ""),
                    "httpVersion": http_version(req.get("httpVersion")), "headers": _slim_headers(req.get("headers")),
                    "queryString": req.get("queryString") or [], "cookies": [], "headersSize": -1,
                    "bodySize": len(str((pd or {}).get("text") or "")),
                    **({"postData": {"mimeType": str(pd.get("mimeType") or ""), "text": str(pd.get("text") or ""),
                                     "params": pd.get("params") or []}} if pd else {})},
        "response": {"status": int(resp.get("status") or 0),
                     "statusText": _CTRL_RE.sub("", str(resp.get("statusText") or "")),
                     "httpVersion": http_version(resp.get("httpVersion")),
                     "headers": _slim_headers(resp.get("headers")), "cookies": [],
                     "content": {"size": len(text), "mimeType": mime, "text": text[:BODY_CAP]},
                     "redirectURL": str(resp.get("redirectURL") or ""), "headersSize": -1, "bodySize": len(text)},
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }


def _key(req: dict) -> tuple:
    sp = urlsplit(str(req.get("url") or ""))
    q = sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)})
    return (str(req.get("method") or "GET").upper(), f"{sp.scheme}://{sp.netloc}{sp.path}", tuple(q),
            tuple(sorted(set(_field_names(req)))))


def _label(url: str) -> str:
    segs = [s for s in urlsplit(url).path.split("/") if s][:1]
    return "/" + "/".join(segs)


def plan_parts(entries: list[dict], include: list[str], exclude: list[str], *, size: int,
               login_url: str = "") -> list[dict]:
    """[{"label", "entries": [slim HAR entries]}] in a stable order."""
    login = login_url.split("?")[0].split("#")[0]
    seen, kept = set(), []
    for e in entries:
        req = (e or {}).get("request") or {}
        url = str(req.get("url") or "").split("#")[0]
        method = str(req.get("method") or "GET").upper()
        if not url or method in ("CONNECT", "OPTIONS") or not importable(e):
            continue
        if not any(_rx(p, url) for p in include) or any(_rx(p, url) for p in exclude):
            continue
        if method != "GET" and login and url.split("?")[0] == login:
            continue                                   # the login request: ZAP must not replay it
        if any(_SECRET_FIELD_RE.search(n) for n in _field_names(req)):
            continue                                   # a password / PIN / one-time code in the body
        k = _key(req)
        if k in seen:
            continue
        seen.add(k)
        kept.append(slim(e))
    groups: dict[str, list[dict]] = {}
    for e in sorted(kept, key=lambda x: (_label(x["request"]["url"]), x["request"]["url"], x["request"]["method"])):
        groups.setdefault(_label(e["request"]["url"]), []).append(e)
    parts, cur, labels = [], [], []

    def flush():
        nonlocal cur, labels
        if cur:
            text = ", ".join(labels)
            parts.append({"label": text if len(text) <= 200 else text[:197] + "...", "entries": cur})
        cur, labels = [], []
    for label, es in groups.items():
        if cur and len(cur) + len(es) > size:
            flush()
        while len(es) > size:
            labels.append(label)
            cur = es[:size]
            flush()
            es = es[size:]
        if es:
            cur += es
            labels.append(label)
    flush()
    return parts


def har_doc(entries: list[dict]) -> str:
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "wstg zap parts", "version": "1"},
                               "entries": entries}}, ensure_ascii=False)


# ---- campaigns -------------------------------------------------------------------------

def campaign_dir(cfg: Config, t: tmod.Target, cid: int) -> Path:
    return tmod.evidence_dir(cfg, t.name) / "_zap-run" / f"campaign-{cid}"


def part_file(cfg: Config, t: tmod.Target, cid: int, seq: int) -> Path:
    return campaign_dir(cfg, t, cid) / f"part-{seq:03d}.har"


def repair_part_file(path: Path) -> tuple[int, int]:
    """Make a part file written before importable()/http_version() existed readable by ZAP's
    import: entries with no response dropped, versions and status texts normalised. Rewritten
    only when something changed. (kept, dropped)."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    entries = (doc.get("log") or {}).get("entries") or []
    before = har_doc(entries)
    kept = [e for e in entries if importable(e)]
    for e in kept:
        for side in ("request", "response"):
            e[side]["httpVersion"] = http_version(e[side].get("httpVersion"))
        e["response"]["statusText"] = _CTRL_RE.sub("", str(e["response"].get("statusText") or ""))
    new = har_doc(kept)
    if new != before:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(new)
        tmp.rename(path)
    return len(kept), len(entries) - len(kept)


def report_dir(cfg: Config, t: tmod.Target, cid: int, seq: int) -> Path:
    return campaign_dir(cfg, t, cid) / f"part-{seq:03d}-reports"


def open_campaign(db: dbmod.Database, t: tmod.Target, plan_row: dict, actor: str, *, restart: bool = False) -> dict:
    """The open campaign of this approved plan (made when there is none). Campaigns of an older
    plan of the tag are closed; restart closes this plan's too and starts again."""
    tag_id = tagmod.selected_id(db, t)
    with db.tx() as conn:
        conn.execute("UPDATE zap_campaigns SET status = 'closed', finished_at = ? WHERE target_id = ? AND tag_id = ? "
                     "AND status = 'open' AND (config_id != ? OR ?)",
                     (dbmod.utcnow(), t.id, tag_id, plan_row["id"], 1 if restart else 0))
        row = conn.execute("SELECT id FROM zap_campaigns WHERE target_id = ? AND tag_id = ? AND config_id = ? "
                           "AND status = 'open'", (t.id, tag_id, plan_row["id"])).fetchone()
        if row:
            cid = row[0]
        else:
            cid = conn.execute("INSERT INTO zap_campaigns (target_id, tag_id, config_id, sha256, created_at, created_by) "
                               "VALUES (?,?,?,?,?,?)", (t.id, tag_id, plan_row["id"], plan_row["sha256"],
                                                        dbmod.utcnow(), actor)).lastrowid
            db.audit(conn, actor, "zap.campaign.open", target=t.name, campaign=cid, config=plan_row["id"])
    return campaign(db, cid)


def campaign(db: dbmod.Database, cid: int) -> dict | None:
    c = db.one("SELECT * FROM zap_campaigns WHERE id = ?", (cid,))
    if c:
        c["parts"] = db.query("SELECT * FROM zap_parts WHERE campaign_id = ? ORDER BY seq", (cid,))
        c["done"] = sum(1 for p in c["parts"] if p["status"] == "complete")
    return c


def latest_campaign(db: dbmod.Database, t: tmod.Target) -> dict | None:
    r = db.one("SELECT id FROM zap_campaigns WHERE target_id = ? AND tag_id = ? ORDER BY id DESC LIMIT 1",
               (t.id, tagmod.selected_id(db, t)))
    return campaign(db, r["id"]) if r else None


def save_parts(cfg: Config, db: dbmod.Database, t: tmod.Target, cid: int, parts: list[dict]) -> None:
    d = campaign_dir(cfg, t, cid)
    d.mkdir(parents=True, exist_ok=True)
    for i, p in enumerate(parts, 1):
        tmp = part_file(cfg, t, cid, i).with_suffix(".tmp")
        tmp.write_text(har_doc(p["entries"]))
        tmp.rename(part_file(cfg, t, cid, i))
    with db.tx() as conn:
        conn.execute("DELETE FROM zap_parts WHERE campaign_id = ?", (cid,))
        conn.executemany("INSERT INTO zap_parts (campaign_id, seq, label, requests) VALUES (?,?,?,?)",
                         [(cid, i, p["label"], len(p["entries"])) for i, p in enumerate(parts, 1)])
        conn.execute("UPDATE zap_campaigns SET discovered_at = ? WHERE id = ?", (dbmod.utcnow(), cid))


def set_requests(db: dbmod.Database, part_id: int, n: int) -> None:
    with db.tx() as conn:
        conn.execute("UPDATE zap_parts SET requests = ? WHERE id = ?", (n, part_id))


def mark_part(db: dbmod.Database, part_id: int, status: str, *, job: int, session: str = "", instances: int = 0,
              message: str = "") -> None:
    with db.tx() as conn:
        conn.execute("UPDATE zap_parts SET status = ?, job_id = ?, session = ?, instances = ?, message = ?, "
                     "finished_at = ? WHERE id = ?",
                     (status, job, session, instances, message, dbmod.utcnow() if status != "pending" else None,
                      part_id))


def finish(db: dbmod.Database, cid: int, version: int) -> None:
    with db.tx() as conn:
        conn.execute("UPDATE zap_campaigns SET status = 'done', finished_at = ?, evidence_ver = ? WHERE id = ?",
                     (dbmod.utcnow(), version, cid))


def drop_files(cfg: Config, t: tmod.Target, cid: int) -> None:
    shutil.rmtree(campaign_dir(cfg, t, cid), ignore_errors=True)


# ---- reports ---------------------------------------------------------------------------

def merge_reports(docs: list[bytes]) -> bytes:
    """One traditional-json report from the part reports: the sites' alerts put together
    (alerts of the same rule on the same site joined, their instances concatenated)."""
    out, sites = None, {}
    for raw in docs:
        d = json.loads(raw.decode("utf-8", "replace"))
        if out is None:
            out = {k: v for k, v in d.items() if k != "site"}
        out["@generated"] = d.get("@generated", out.get("@generated", ""))
        for s in d.get("site") or []:
            key = (s.get("@name"), s.get("@host"), s.get("@port"))
            dst = sites.setdefault(key, {**{k: v for k, v in s.items() if k != "alerts"}, "alerts": []})
            for a in s.get("alerts") or []:
                same = next((x for x in dst["alerts"] if x.get("pluginid") == a.get("pluginid")
                             and x.get("alertRef") == a.get("alertRef") and x.get("name") == a.get("name")), None)
                if same:
                    same["instances"] = (same.get("instances") or []) + (a.get("instances") or [])
                    same["count"] = str(len(same["instances"]))
                else:
                    dst["alerts"].append(dict(a))
    out = out or {}
    out["site"] = list(sites.values())
    return json.dumps(out, ensure_ascii=False).encode()
