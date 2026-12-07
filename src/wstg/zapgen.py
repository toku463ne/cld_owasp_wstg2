"""ZAP Automation Framework plan built from the collected evidence.

`wstg zap-gen TARGET` (or Scanners tab > ZAP) fills a ZAP Automation Framework template
(WSTG_ZAP_TEMPLATE, default catalog/zap/full-auth.yaml.j2, a Jinja template) from what the tool already
knows about the target, for the selected tag:

  urls / includePaths   from the scope record only (Settings and scope); every include
                        starts with `^` and the host name is closed by `/`, so a longer
                        host name (www.example.com.attacker.test) never matches
  technology.exclude    from whatweb, the Server/X-Powered-By headers of http-root-https,
                        nmap-external-allports and retire.js results (when a retire*.json
                        is in the evidence), through catalog/zap/tech.yaml
  excludePaths          the template's own entries plus katana-crawl and har-browse URLs
                        that match catalog/zap/exclude.yaml (logout, delete, ...)
  authentication        the login request of a logged-in har-browse capture, with the
                        credential values replaced by {%username%}/{%password%}; a CSRF-like
                        field, an MFA field or a CAPTCHA makes it the browser method
  alertFilter           the false-positive filters a person made (zap_report.py), until
                        their review date

The AI never writes the YAML. What needs judgement (more exclusions among the crawled
URLs, the logged-in marker, technologies the evidence does not settle) is asked in a
prompt whose JSON answer zap_ai.py validates; the validated answer is merged here.

The result is a proposal: it is shown as a diff against the approved plan (or the
template) and can be downloaded only after an admin approves it. This module never
contacts the target.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

import yaml

from . import catalog as catmod
from . import db as dbmod
from . import entrypoints as ep
from . import evidence as evmod
from . import har as harmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config

ZAP_DIR = catmod.CATALOG_DIR / "zap"
DEFAULT_TEMPLATE = ZAP_DIR / "full-auth.yaml.j2"
MAX_URLS = 20_000              # URLs read from the crawl and the HAR
MAX_EXCLUDES = 200             # excludePaths proposed from the evidence
MAX_FINGERPRINTS = 400
MAX_MARKER_CANDIDATES = 40
MARKER_COVERAGE = 0.5          # share of the captured logged-in pages a logged-in marker must be on

_PASS_FIELD_RE = re.compile(r"(?i)^(pass|passwd|password|pwd|passcode|pin)$|pass(word)?$")
_USER_FIELD_RE = re.compile(r"(?i)^(user|username|user_name|login|login_id|loginid|email|e-mail|mail|"
                            r"userid|user_id|account|account_id)$")
_CSRF_FIELD_RE = re.compile(r"(?i)(csrf|xsrf|authenticity_token|requestverificationtoken|^_?token$|"
                            r"_token$|nonce|__viewstate|__eventvalidation|state$)")
_MFA_FIELD_RE = re.compile(r"(?i)(otp|totp|mfa|2fa|two[-_]?factor|one[-_]?time|verification[-_]?code|"
                           r"auth[-_]?code|security[-_]?code|^code$|^token_code$)")
_CAPTCHA_FIELD_RE = re.compile(r"(?i)(captcha|g-recaptcha-response|h-captcha-response|cf-turnstile-response)")
_CAPTCHA_URL_RE = re.compile(r"(?i)(google\.com/recaptcha|gstatic\.com/recaptcha|recaptcha\.net|hcaptcha\.com|"
                             r"challenges\.cloudflare\.com/turnstile)")
_CLICKABLE_RE = re.compile(r"(?is)<(a|button)\b[^>]*>\s*([^<>]{2,40}?)\s*</\1>")
_SUBMIT_RE = re.compile(r'(?i)<input\b[^>]*type=["\']?submit["\']?[^>]*value=["\']([^"\'<>]{2,40})["\']')


class ZapError(Exception):
    pass


# ---- tables ----------------------------------------------------------------------------

def load_tables(directory: Path | None = None) -> dict:
    d = directory or ZAP_DIR
    tech = yaml.safe_load((d / "tech.yaml").read_text())
    excl = yaml.safe_load((d / "exclude.yaml").read_text())
    return {"tech": tech, "exclude": excl}


def check_tables(tables: dict) -> list[str]:
    """Problems of the two tables (catalog-check)."""
    probs = []
    tech = tables.get("tech") or {}
    cats = tech.get("categories") or {}
    names = set()
    for t in tech.get("technologies") or []:
        name = str(t.get("zap", ""))
        names.add(name)
        if name.split(".", 1)[0] not in cats:
            probs.append(f"zap/tech: {name}: unknown category")
        for rx in t.get("match") or []:
            try:
                re.compile(rx)
            except re.error as e:
                probs.append(f"zap/tech: {name}: bad regex {rx!r}: {e}")
    for t in tech.get("technologies") or []:
        for r in t.get("requires") or []:
            if r not in names:
                probs.append(f"zap/tech: {t.get('zap')}: requires unknown {r}")
    for n in tech.get("never_exclude") or []:
        if n not in names:
            probs.append(f"zap/tech: never_exclude: unknown {n}")
    for p in (tables.get("exclude") or {}).get("patterns") or []:
        try:
            re.compile(p.get("match", ""))
        except re.error as e:
            probs.append(f"zap/exclude: {p.get('name')}: bad regex: {e}")
    return probs


# ---- scope -----------------------------------------------------------------------------

def _host_rx(host: str) -> str:
    if host.startswith("*."):
        return r"[^/:@]+\." + re.escape(host[2:])
    return re.escape(host)


def scope_paths(scope: tmod.Scope, base_url: str) -> tuple[list[str], list[str]]:
    """(urls, includePaths) from the scope record alone. Each include is anchored with `^`
    and closes the host (and port) with `/`."""
    ports = scope.allowed_ports or (80, 443)
    include = []
    for host in scope.allowed_hosts:
        h = _host_rx(host)
        for p in ports:
            if p == 443:
                include.append(f"^https://{h}/.*")
            elif p == 80:
                include.append(f"^http://{h}/.*")
            else:
                include.append(f"^https?://{h}:{p}/.*")
    include = list(dict.fromkeys(include))
    url = base_url.rstrip("/") + "/"
    if not in_scope(url, include):
        raise ZapError(f"the base URL {url} is not inside the scope's hosts and ports")
    return [url], include


def in_scope(url: str, include: list[str]) -> bool:
    return any(re.match(rx, url) for rx in include)


# ---- reading evidence ------------------------------------------------------------------

def _latest(store: evmod.Store, t: tmod.Target, eid: str) -> evmod.Version | None:
    return store.load(t.name, eid)


def _read(p: Path, limit: int = 5_000_000) -> str:
    try:
        with p.open("rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _whatweb_lines(path: Path) -> list[str]:
    text = _read(path)
    rows = []
    try:
        data = json.loads(text)
        rows = data if isinstance(data, list) else [data]
    except ValueError:
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    out = []
    for r in rows:
        for name, info in ((r or {}).get("plugins") or {}).items():
            vals = []
            if isinstance(info, dict):
                for k in ("string", "version", "os", "module"):
                    vals += [str(v) for v in info.get(k) or []]
            out.append(" ".join([name, *vals]).strip())
    return out


_HEADER_KEEP = re.compile(r"(?i)^(server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-generator|via):")


def _header_lines(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if _HEADER_KEEP.match(line):
            out.append(line)
        elif line.lower().startswith("set-cookie:"):
            out.append("Set-Cookie: " + line.split(":", 1)[1].split("=", 1)[0].strip())   # the name only
    return out


_NMAP_KEEP = re.compile(r"^\d+/(tcp|udp)\s+open\b|^(OS details|Running|Service Info|OS CPE|Aggressive OS)", re.I)


def _nmap_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if _NMAP_KEEP.search(ln.strip())]


def _retire_lines(path: Path) -> list[str]:
    try:
        data = json.loads(_read(path))
    except ValueError:
        return []
    rows = data.get("data") if isinstance(data, dict) else data
    out = []
    for f in rows or []:
        for r in (f or {}).get("results") or []:
            out.append(f"{r.get('component', '')} {r.get('version', '')}".strip())
    return out


def fingerprints(store: evmod.Store, t: tmod.Target) -> tuple[list[tuple[str, str]], dict, list[str]]:
    """([(source, line)], {evidence id: version read}, notes)."""
    fps: list[tuple[str, str]] = []
    inputs: dict[str, int] = {}
    notes: list[str] = []
    v = _latest(store, t, "whatweb")
    if v:
        inputs["whatweb"] = v.version
        fps += [("whatweb", ln) for ln in _whatweb_lines(v.path / "whatweb.json")]
    else:
        notes.append("whatweb is not collected under this tag")
    v = _latest(store, t, "http-root-https")
    if v:
        inputs["http-root-https"] = v.version
        fps += [("http-root-https", ln) for ln in _header_lines(_read(v.path / "stdout.txt"))]
    else:
        notes.append("http-root-https (response headers) is not collected under this tag")
    v = _latest(store, t, "nmap-external-allports")
    if v:
        inputs["nmap-external-allports"] = v.version
        for p in ep._files(v.path):
            if p.suffix.lower() in (".txt", ".nmap", ".log", "") or "nmap" in p.name.lower():
                fps += [("nmap-external-allports", ln) for ln in _nmap_lines(_read(p))]
    else:
        notes.append("nmap-external-allports is not collected under this tag")
    retire = 0
    for eid in ("site-assets", "whatweb", "nmap-external-allports", "http-root-https"):
        v = _latest(store, t, eid)
        if not v:
            continue
        for p in sorted([*v.path.glob("retire*.json"), *v.path.glob("items/*retire*.json")]):
            lines = _retire_lines(p)
            retire += len(lines)
            inputs.setdefault(eid, v.version)
            fps += [(f"retire ({eid})", ln) for ln in lines]
    if not retire:
        notes.append("no retire.js result file (retire*.json) in the evidence; not used")
    seen, out = set(), []
    for fp in fps:
        if fp not in seen and fp[1]:
            seen.add(fp)
            out.append(fp)
    return out[:MAX_FINGERPRINTS], inputs, notes


# ---- technology ------------------------------------------------------------------------

def _cat(name: str) -> str:
    return name.split(".", 1)[0]


def detect(fps: list[tuple[str, str]], tech_table: dict) -> dict[str, list[str]]:
    """{ZAP technology: [source: line, ...]} for every technology a fingerprint matches."""
    found: dict[str, list[str]] = {}
    for t in tech_table.get("technologies") or []:
        for rx in t.get("match") or []:
            for src, line in fps:
                if re.search(rx, line):
                    found.setdefault(t["zap"], [])
                    item = f"{src}: {line}"
                    if item not in found[t["zap"]]:
                        found[t["zap"]].append(item)
    return found


def tech_plan(detected: dict[str, list[str]], tech_table: dict) -> dict:
    """detected (kept), exclude {name: reason} (decided by a table rule) and unknown (for
    the AI; kept without an answer)."""
    cats = tech_table.get("categories") or {}
    never = set(tech_table.get("never_exclude") or [])
    known = {}
    for name in detected:
        known.setdefault(_cat(name), []).append(name)
    exclude, unknown = {}, []
    for t in tech_table.get("technologies") or []:
        name = t["zap"]
        if name in detected or name in never:
            continue
        c = _cat(name)
        req = t.get("requires") or []
        if (cats.get(c) or {}).get("exclusive") and known.get(c):
            exclude[name] = f"{c} is {', '.join(sorted(known[c]))}"
        elif req and not any(r in detected for r in req) and known.get(_cat(req[0])) \
                and (cats.get(_cat(req[0])) or {}).get("exclusive"):
            exclude[name] = f"needs {' or '.join(req)}; {_cat(req[0])} is {', '.join(sorted(known[_cat(req[0])]))}"
        else:
            unknown.append(name)
    return {"detected": {k: detected[k] for k in sorted(detected)}, "exclude": exclude, "unknown": unknown}


# ---- URLs and exclusions ---------------------------------------------------------------

def _har_files(store: evmod.Store, t: tmod.Target) -> tuple[list[Path], int | None]:
    v = _latest(store, t, "har-browse")
    if not v:
        return [], None
    return [p for p in ep._files(v.path) if p.suffix.lower() == ".har"], v.version


def evidence_urls(store: evmod.Store, t: tmod.Target, include: list[str]) -> tuple[list[tuple[str, str]], dict]:
    """In-scope URLs of katana-crawl and har-browse: [(source, url)], inputs."""
    out, seen, inputs = [], set(), {}
    v = _latest(store, t, "katana-crawl")
    if v:
        inputs["katana-crawl"] = v.version
        for line in _read(v.path / "katana.txt").splitlines():
            u = line.strip()
            if u and u not in seen and in_scope(u, include):
                seen.add(u)
                out.append(("katana-crawl", u))
            if len(out) >= MAX_URLS:
                return out, inputs
    files, ver = _har_files(store, t)
    if ver:
        inputs["har-browse"] = ver
    for f in files:
        for e in harmod._load(f) or []:
            u = str((e.get("request") or {}).get("url", ""))
            if u and u not in seen and in_scope(u, include):
                seen.add(u)
                out.append(("har-browse", u))
            if len(out) >= MAX_URLS:
                return out, inputs
    return out, inputs


def _path_rx(path: str) -> str:
    """A path regex: ID-like segments (harmod._template) become one segment of anything."""
    parts = []
    for seg in harmod._template(path or "/").split("/"):
        parts.append("[^/]+" if re.fullmatch(r"<(id|uuid|hex|token)>", seg) else re.escape(seg))
    return "/".join(parts) or "/"


def url_exclusion(url: str, hit_in_query: tuple[str, str] | None = None) -> str:
    """An excludePaths regex for one URL (its ID segments generalised). With hit_in_query
    (name, value), the regex pins that query parameter instead of every query."""
    sp = urlsplit(url)
    origin = re.escape(f"{sp.scheme}://{sp.netloc}")
    base = "^" + origin + _path_rx(sp.path or "/")
    if not hit_in_query:
        return base + r"(\?.*)?$"
    k, v = hit_in_query
    vrx = "[^&]*" if (re.fullmatch(r"\d+", v) or harmod._looks_token(v) or len(v) > 40) else re.escape(v)
    return base + r"\?(.*&)?" + re.escape(k) + "=" + vrx + "(&.*)?$"


def exclusion_candidates(urls: list[tuple[str, str]], patterns: list[dict]) -> list[dict]:
    out, seen = [], set()
    for src, u in urls:
        sp = urlsplit(u)
        for p in patterns:
            rx = p["match"]
            if re.search(rx, sp.path or "/"):
                pat = url_exclusion(u)
            else:
                hit = next(((k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True)
                            if re.search(rx, f"{k}={v}")), None)
                if not hit:
                    continue
                pat = url_exclusion(u, hit)
            if pat not in seen:
                seen.add(pat)
                out.append({"pattern": pat, "reason": f"{p['name']}: {harmod._template(sp.path)}", "source": src})
            break
        if len(out) >= MAX_EXCLUDES:
            break
    return out


def offered_urls(urls: list[tuple[str, str]], limit: int = 300) -> list[str]:
    """Distinct URL shapes (origin + templated path, no query) offered to the AI."""
    out = []
    for _, u in urls:
        sp = urlsplit(u)
        s = f"{sp.scheme}://{sp.netloc}{harmod._template(sp.path or '/')}"
        if s not in out:
            out.append(s)
        if len(out) >= limit:
            break
    return out


def offered_exclusion(shape: str) -> str:
    """excludePaths regex for a URL shape of offered_urls()."""
    sp = urlsplit(shape)
    segs = [("[^/]+" if re.fullmatch(r"<(id|uuid|hex|token)>", s) else re.escape(s)) for s in sp.path.split("/")]
    return "^" + re.escape(f"{sp.scheme}://{sp.netloc}") + ("/".join(segs) or "/") + r"(\?.*)?$"


# ---- login -----------------------------------------------------------------------------

def _header(req: dict, name: str) -> str:
    for h in req.get("headers") or []:
        if str(h.get("name", "")).lower() == name:
            return str(h.get("value", ""))
    return ""


def _form_pairs(req: dict) -> list[tuple[str, str]] | None:
    post = req.get("postData") or {}
    if post.get("params"):
        return [(str(p.get("name", "")), str(p.get("value", ""))) for p in post["params"] if p.get("name")]
    mime = (post.get("mimeType") or _header(req, "content-type")).lower()
    if "x-www-form-urlencoded" in mime:
        return parse_qsl(post.get("text") or "", keep_blank_values=True)
    return None


def _json_body(req: dict):
    post = req.get("postData") or {}
    mime = (post.get("mimeType") or _header(req, "content-type")).lower()
    if "json" not in mime:
        return None
    try:
        return json.loads(post.get("text") or "")
    except ValueError:
        return None


def _leaves(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from _leaves(v, prefix)
    else:
        yield prefix, obj


def _field_names(req: dict) -> list[str]:
    pairs = _form_pairs(req)
    if pairs is not None:
        return [n for n, _ in pairs]
    body = _json_body(req)
    if body is not None:
        return [k for k, _ in _leaves(body)]
    mime = ((req.get("postData") or {}).get("mimeType") or "").lower()
    if "multipart" in mime:
        return re.findall(r'name="([^"]+)"', (req.get("postData") or {}).get("text") or "")
    return []


def _replace_json(obj, user_done: list):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if not isinstance(v, (dict, list)) and _PASS_FIELD_RE.search(k):
                out[k] = "{%password%}"
            elif not isinstance(v, (dict, list)) and _USER_FIELD_RE.match(k) and not user_done:
                out[k] = "{%username%}"
                user_done.append(k)
            elif not isinstance(v, (dict, list)) and (_CSRF_FIELD_RE.search(k) or harmod._looks_token(v)):
                out[k] = ""
            else:
                out[k] = _replace_json(v, user_done)
        return out
    if isinstance(obj, list):
        return [_replace_json(v, user_done) for v in obj]
    return obj


def _ctype(resp: dict) -> str:
    return (harmod._content_type(resp) or str((resp.get("content") or {}).get("mimeType") or "")).lower()


def _html_bodies(entries: list) -> list[str]:
    out = []
    for e in entries:
        resp = e.get("response") or {}
        if "html" in _ctype(resp):
            body = harmod._body_text(resp)
            if body:
                out.append(body)
    return out


def _clickables(bodies: list[str]) -> list[str]:
    seen = []
    for b in bodies:
        for m in _CLICKABLE_RE.finditer(b):
            s = re.sub(r"\s+", " ", m.group(2)).strip()
            if s and s not in seen and not re.search(r"[{}<>\\]", s):
                seen.append(s)
        for m in _SUBMIT_RE.finditer(b):
            s = m.group(1).strip()
            if s and s not in seen:
                seen.append(s)
    return seen


SESSION_HINT = ("a Cookie header given when the run starts, or taken from the latest browser capture; ZAP "
                "cannot log in again when it expires")
AUTH_MODES = ("auto", "session", "none")


def login_plan(store: evmod.Store, t: tmod.Target, base_url: str, include: list[str], tables: dict) -> dict:
    """The authentication block, its warnings and the verification candidates.

    {"method": form|json|browser|session|none, "loginPageUrl", "loginRequestUrl", "loginRequestBody",
     "warnings": [...], "logged_in": [...], "logged_out": [...], "role": str, "source": str}"""
    files, _ = _har_files(store, t)
    anon_entries, roles = [], []
    for f in files:
        role = harmod._role(f.name)
        entries = harmod._load(f) or []
        if harmod._ANON_ROLE_RE.match(role):
            anon_entries += entries
        else:
            roles.append((role, f.name, entries))
    plan = {"method": "none", "warnings": [], "logged_in": [], "logged_out": [], "role": "", "source": ""}
    if not files:
        plan["warnings"].append("har-browse is not collected under this tag: the plan scans without logging in")
        return plan
    if not roles:
        plan["warnings"].append("har-browse has no logged-in capture (only anonymous roles): the plan scans "
                                "without logging in")
        return plan

    for role, fname, entries in roles:
        for i, e in enumerate(entries):
            req = e.get("request") or {}
            if str(req.get("method", "")).upper() != "POST":
                continue
            url = str(req.get("url", ""))
            if not in_scope(url, include):
                continue
            names = _field_names(req)
            if not any(_PASS_FIELD_RE.search(n) for n in names):
                continue
            plan.update(role=role, source=f"har-browse {fname} entry {i + 1}")
            sp = urlsplit(url)
            if sp.query:
                plan["warnings"].append("the login URL had a query string; it is left out of loginRequestUrl")
            plan["loginRequestUrl"] = f"{sp.scheme}://{sp.netloc}{sp.path}"
            ref = _header(req, "referer")
            page = ref if ref and in_scope(ref, include) else ""
            if not page:
                for prev in reversed(entries[:i]):
                    pr = prev.get("request") or {}
                    if str(pr.get("method", "")).upper() == "GET" and "html" in _ctype(
                            prev.get("response") or {}) and in_scope(str(pr.get("url", "")), include):
                        page = str(pr.get("url", ""))
                        break
            plan["loginPageUrl"] = (page or plan["loginRequestUrl"]).split("#", 1)[0]

            pairs, body = _form_pairs(req), _json_body(req)
            if pairs is not None:
                plan["method"] = "form"
                out, user_done = [], False
                for n, v in pairs:
                    if _PASS_FIELD_RE.search(n):
                        val = "{%password%}"
                    elif _USER_FIELD_RE.match(n) and not user_done:
                        val, user_done = "{%username%}", True
                    elif _CSRF_FIELD_RE.search(n) or harmod._looks_token(v):
                        val = ""
                    else:
                        val = quote(v, safe="")
                    out.append(f"{quote(n, safe='[]')}={val}")
                plan["loginRequestBody"] = "&".join(out)
                if not user_done:
                    plan["warnings"].append("no user-name field recognised in the login body; check loginRequestBody")
            elif body is not None:
                plan["method"] = "json"
                user = []
                plan["loginRequestBody"] = json.dumps(_replace_json(body, user), ensure_ascii=False,
                                                      separators=(",", ":"))
                if not user:
                    plan["warnings"].append("no user-name field recognised in the login body; check loginRequestBody")
            else:
                plan["method"] = "browser"
                plan["warnings"].append("the login body is neither a form nor JSON: use the browser method")

            csrf = [n for n in names if _CSRF_FIELD_RE.search(n)]
            if csrf:
                plan["warnings"].append(
                    f"the login body carries a CSRF-like field ({', '.join(csrf)}): the form/json method would "
                    "replay a stale value; the browser method is used")
            later = [n for e2 in entries[i:] for n in _field_names(e2.get("request") or {})
                     if str((e2.get("request") or {}).get("method", "")).upper() == "POST"]
            mfa = sorted({n for n in later if _MFA_FIELD_RE.search(n)})
            if mfa:
                plan["warnings"].append(f"the login flow asks for a second factor ({', '.join(mfa)}): ZAP cannot "
                                        "answer it; the plan uses the session of a person's login (" + SESSION_HINT
                                        + "), or ask for an account without MFA")
            cap = sorted({n for n in names if _CAPTCHA_FIELD_RE.search(n)})
            cap_urls = any(_CAPTCHA_URL_RE.search(str((x.get("request") or {}).get("url", ""))) for x in entries)
            if cap or cap_urls:
                plan["warnings"].append("the login page uses a CAPTCHA" + (f" ({', '.join(cap)})" if cap else "")
                                        + ": ZAP cannot solve it; the plan uses the session of a person's login ("
                                        + SESSION_HINT + "), or ask for the CAPTCHA to be disabled for the scan "
                                        "account and generate again with the login method 'auto'")
            if mfa or cap or cap_urls:
                plan["method"] = "session"        # nobody but a person gets through: hand ZAP a person's session
                plan["warnings"] = _session_warnings(plan["warnings"])
            elif csrf:
                plan["method"] = "browser"

            # Verification candidates: clickable texts on logged-in pages that the
            # anonymous pages and the login page do not show (logged in), and markers
            # of the login form (logged out).
            after = _html_bodies(entries[i + 1:])
            login_page = _html_bodies([p for p in entries[:i]
                                       if str((p.get("request") or {}).get("url", "")).split("#")[0]
                                       == plan["loginPageUrl"]]) or _html_bodies(entries[:i])
            anon = _html_bodies(anon_entries) + login_page
            fixed_in = tables["exclude"].get("logged_in_markers") or []
            cands = [m for m in fixed_in if any(m in b for b in after) and not any(m in b for b in anon)]
            cands += [s for s in _clickables(after) if s not in cands and not any(s in b for b in anon)]
            # A marker must be on most logged-in pages, not on one by chance (a real plan took a
            # "Google Chrome" link of one page): kept by how many whole pages show it, fixed first.
            pages = [b for b in after if "<html" in b[:2000].lower()] or after
            need = max(1, math.ceil(len(pages) * MARKER_COVERAGE))
            cover = {m: sum(m in b for b in pages) for m in cands}
            cands = sorted((m for m in cands if cover[m] >= need), key=lambda m: -cover[m])
            plan["logged_in"] = cands[:MAX_MARKER_CANDIDATES]
            fixed_out = tables["exclude"].get("logged_out_markers") or []
            outs = [m for m in fixed_out if any(m in b for b in login_page) and not any(m in b for b in after)]
            outs += [s for s in _clickables(login_page) if s not in outs and not any(s in b for b in after)]
            plan["logged_out"] = outs[:MAX_MARKER_CANDIDATES]
            plan["logged_in_marker"] = plan["logged_in"][0] if plan["logged_in"] else ""
            plan["logged_out_marker"] = plan["logged_out"][0] if plan["logged_out"] else ""
            if not plan["logged_in_marker"]:
                plan["warnings"].append("no logged-in marker found: ZAP's autodetect verification is used; "
                                        "check that the scan stays logged in")
            return plan

    plan["method"] = "browser"
    plan["loginPageUrl"] = base_url.rstrip("/") + "/"
    plan["warnings"].append("no login request (a POST with a password field) found in the logged-in har-browse "
                            "capture: the browser method starts from the base URL; set loginPageUrl")
    plan["logged_in_marker"] = plan["logged_out_marker"] = ""
    return plan


def marker_seen(store: evmod.Store, t: tmod.Target, marker: str) -> bool:
    """Whether `marker` occurs in an HTML body of the har-browse capture (AI answer check)."""
    files, _ = _har_files(store, t)
    for f in files:
        if any(marker in b for b in _html_bodies(harmod._load(f) or [])):
            return True
    return False


# ---- the draft -------------------------------------------------------------------------

def template_path(cfg: Config) -> Path:
    return Path(cfg.zap_template).expanduser() if cfg.zap_template else DEFAULT_TEMPLATE


def build_draft(cfg: Config, db: dbmod.Database, store: evmod.Store, t: tmod.Target,
                tables: dict | None = None) -> dict:
    """Everything the plan is made of, before the AI answer and the rendering."""
    if t.type != "fqdn":
        raise ZapError("a ZAP plan needs an FQDN target")
    tables = tables or load_tables()
    scope = tmod.get_scope(db, t)
    probs = tmod.scope_problems(scope)
    if probs:
        raise ZapError("the scope record does not allow it yet: " + "; ".join(probs))
    base_url = scope.base_url or f"https://{t.name}"
    urls, include = scope_paths(scope, base_url)
    fps, inputs, notes = fingerprints(store, t)
    tech = tech_plan(detect(fps, tables["tech"]), tables["tech"])
    found, more = evidence_urls(store, t, include)
    inputs.update(more)
    if "katana-crawl" not in more:
        notes.append("katana-crawl is not collected under this tag")
    auth = login_plan(store, t, base_url, include, tables)
    from . import zap_report
    tag = tagmod.selected(db, t)
    return {
        "target": t.name, "tag": tag["name"] if tag else "", "base_url": base_url,
        "urls": urls, "include": include,
        "exclude": exclusion_candidates(found, tables["exclude"].get("patterns") or []),
        "offered_urls": offered_urls(found),
        "tech": tech, "fingerprints": [list(f) for f in fps], "auth": auth,
        "filters": [f for f in zap_report.filters(db, t, tagmod.selected_id(db, t)) if f["in_plan"]],
        "inputs": inputs, "notes": notes, "ai": None,
    }


# ---- rendering -------------------------------------------------------------------------

def _q(marker: str) -> str:
    if "\\E" in marker:
        raise ZapError(f"marker {marker!r} cannot be quoted")
    return "\\Q" + marker + "\\E"


_JINJA = None


def _jinja():
    """A Jinja environment whose delimiters do not clash with ZAP's own {{...}} / {%...%}."""
    global _JINJA
    if _JINJA is None:
        import jinja2
        env = jinja2.Environment(block_start_string="<%", block_end_string="%>", variable_start_string="<<",
                                 variable_end_string=">>", comment_start_string="<#", comment_end_string="#>",
                                 trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True,
                                 undefined=jinja2.StrictUndefined, autoescape=False)
        env.filters["q"] = lambda v: json.dumps("" if v is None else str(v), ensure_ascii=False)
        _JINJA = env
    return _JINJA


def template_vars(draft: dict, now: str | None = None) -> dict:
    """What the template sees: the draft, flattened to plain values."""
    auth = draft["auth"]
    a = None
    if auth["method"] not in ("none", "session"):
        marker = auth.get("logged_in_marker")
        a = {"method": auth["method"], "loginPageUrl": auth.get("loginPageUrl", ""),
             "loginRequestUrl": auth.get("loginRequestUrl", ""), "loginRequestBody": auth.get("loginRequestBody", ""),
             "verification": "response" if marker else "autodetect",
             "loggedInRegex": _q(marker) if marker else "",
             "loggedOutRegex": _q(auth["logged_out_marker"]) if marker and auth.get("logged_out_marker") else ""}
    return {
        "target": draft["target"], "tag": draft.get("tag") or "",
        "generated": now or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "inputs": ", ".join(f"{k} v{v}" for k, v in sorted(draft["inputs"].items())) or "no evidence",
        "ai_summary": (draft.get("ai") or {}).get("summary", ""),
        "warnings": list(auth.get("warnings") or []),
        "urls": list(draft["urls"]), "include": list(draft["include"]),
        "exclude": [x["pattern"] for x in draft["exclude"]],
        "tech_exclude": sorted(draft["tech"]["exclude"]),
        "auth": a, "user": "scanuser" if a else "",
        # every includePath (http and https, each host): one rule for the first only left
        # https requests without the cookie when port 80 came first in the scope ("url" is
        # kept for an older custom template)
        "session": {"urls": list(draft["include"]), "url": draft["include"][0]} if auth["method"] == "session" else None,
        "filters": [{"ruleId": int(f["rule_id"]), "url": f["url_regex"], "parameter": f["param"] or ""}
                    for f in draft.get("filters") or []],
    }


def render(draft: dict, template_text: str, now: str | None = None) -> str:
    """Fill the Jinja template; the result must be YAML whose scope is exactly the draft's."""
    import jinja2
    try:
        text = _jinja().from_string(template_text).render(**template_vars(draft, now))
    except jinja2.TemplateError as e:
        raise ZapError(f"the ZAP template cannot be rendered: {e}") from None
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ZapError(f"the rendered plan is not valid YAML: {e}") from None
    ctxs = (doc.get("env") or {}).get("contexts") if isinstance(doc, dict) else None
    if not ctxs or not isinstance(ctxs, list):
        raise ZapError("the rendered plan has no env.contexts")
    for c in ctxs:
        if c.get("urls") != draft["urls"] or c.get("includePaths") != draft["include"]:
            raise ZapError("the template changes the scope (urls / includePaths must be exactly the ones given)")
    return text


def sources(draft: dict) -> list[dict]:
    """Where each part of the plan came from, for the page next to the diff."""
    out = [{"part": "urls / includePaths", "from": "Settings and scope", "value": ", ".join(draft["include"])}]
    for x in draft["exclude"]:
        out.append({"part": "excludePaths", "from": x.get("source", ""), "value": f"{x['pattern']}  ({x['reason']})"})
    for name, why in sorted(draft["tech"]["exclude"].items()):
        out.append({"part": "technology.exclude", "from": "AI" if why.startswith("AI:") else "zap/tech.yaml rule",
                    "value": f"{name}: {why}"})
    for name, lines in draft["tech"]["detected"].items():
        out.append({"part": "technology (kept, detected)", "from": "; ".join(lines[:3]), "value": name})
    if draft["tech"]["unknown"]:
        out.append({"part": "technology (kept, unknown)", "from": "not settled by the evidence",
                    "value": ", ".join(draft["tech"]["unknown"])})
    a = draft["auth"]
    out.append({"part": "authentication", "from": a.get("source") or "-",
                "value": f"{a['method']} {a.get('loginRequestUrl') or a.get('loginPageUrl') or ''}".strip()})
    if a.get("logged_in_marker"):
        out.append({"part": "loggedInRegex", "from": a.get("marker_from", "first candidate"),
                    "value": a["logged_in_marker"]})
    for f in draft.get("filters") or []:
        out.append({"part": "alertFilter", "from": f"made by {f['created_by']}, review by {f['review_by']}",
                    "value": f"rule {f['rule_id']} {f['url_regex']} {f['param']}".strip()})
    return out


# ---- proposals and approval ------------------------------------------------------------

def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


_LOGIN_BODY_WARNINGS = ("no user-name field", "CSRF-like field", "query string", "neither a form nor JSON",
                        "no login request")


def _session_warnings(warnings: list[str]) -> list[str]:
    """With a person's session ZAP sends no login request: warnings about the login body do not apply."""
    return [w for w in warnings if not any(k in w for k in _LOGIN_BODY_WARNINGS)]


def apply_auth_mode(draft: dict, mode: str) -> dict:
    """The login method an admin chose: auto (what the evidence suggests), session (a person's
    session cookie given at run time) or none (scan without logging in)."""
    if mode not in AUTH_MODES:
        raise ZapError(f"login method must be one of {', '.join(AUTH_MODES)}")
    a = draft["auth"]
    a["mode"] = mode
    if mode == "session" and a["method"] != "session":
        a["method"] = "session"
        a["warnings"] = [w for w in _session_warnings(a["warnings"]) if "CAPTCHA" not in w and "second factor" not in w]
        a["warnings"].append("login method 'session' chosen: ZAP gets the session of a person's login ("
                             + SESSION_HINT + ")")
    elif mode == "none" and a["method"] != "none":
        a["method"] = "none"
        a["warnings"] = ["login method 'none' chosen: the plan scans only what is reachable without logging in"]
    return draft


def generate(cfg: Config, db: dbmod.Database, store: evmod.Store, t: tmod.Target, actor: str,
             tables: dict | None = None, auth_mode: str = "auto") -> dict:
    """Build, merge the stored AI answer, render and save a new proposal. Returns its row."""
    from . import zap_ai
    tp = template_path(cfg)
    if not tp.is_file():
        raise ZapError(f"ZAP template not found: {tp} (set WSTG_ZAP_TEMPLATE)")
    draft = build_draft(cfg, db, store, t, tables)
    answer = zap_ai.load_plan_answer(cfg, t)
    if answer:
        draft = zap_ai.merge(draft, answer)
    draft = apply_auth_mode(draft, auth_mode)
    text = render(draft, tp.read_text())
    plan = {"draft": draft, "sources": sources(draft)}
    tag_id = tagmod.selected_id(db, t)
    now = dbmod.utcnow()
    with db.tx() as conn:
        conn.execute("UPDATE zap_configs SET status = 'superseded' WHERE target_id = ? AND tag_id = ? "
                     "AND status = 'proposed'", (t.id, tag_id))
        cur = conn.execute("INSERT INTO zap_configs (target_id, tag_id, status, yaml, sha256, plan, created_at, "
                           "created_by) VALUES (?,?,?,?,?,?,?,?)",
                           (t.id, tag_id, "proposed", text, _sha(text), json.dumps(plan, ensure_ascii=False),
                            now, actor))
        db.audit(conn, actor, "zap.generate", target=t.name, tag=draft["tag"], config=cur.lastrowid)
    return config(db, t, cur.lastrowid)


def config(db: dbmod.Database, t: tmod.Target, config_id: int) -> dict | None:
    r = db.one("SELECT * FROM zap_configs WHERE id = ? AND target_id = ?", (config_id, t.id))
    if r:
        r["plan"] = json.loads(r["plan"])
    return r


def current(db: dbmod.Database, t: tmod.Target, status: str, tag_id: int | None = None) -> dict | None:
    tag_id = tagmod.selected_id(db, t) if tag_id is None else tag_id
    r = db.one("SELECT * FROM zap_configs WHERE target_id = ? AND tag_id = ? AND status = ? ORDER BY id DESC LIMIT 1",
               (t.id, tag_id, status))
    if r:
        r["plan"] = json.loads(r["plan"])
    return r


def approve(db: dbmod.Database, t: tmod.Target, config_id: int, sha256: str, actor: str) -> dict:
    """Approve the current proposal of the selected tag. `sha256` is the hash the approver
    saw, so a proposal replaced in the meantime is not approved by mistake."""
    tag_id = tagmod.selected_id(db, t)
    prop = current(db, t, "proposed", tag_id)
    if not prop or prop["id"] != config_id:
        raise ZapError("this proposal is no longer the current one; reload the page")
    if not sha256 or sha256 != prop["sha256"] or _sha(prop["yaml"]) != prop["sha256"]:
        raise ZapError("the proposal changed since it was shown; reload the page")
    now = dbmod.utcnow()
    with db.tx() as conn:
        conn.execute("UPDATE zap_configs SET status = 'superseded' WHERE target_id = ? AND tag_id = ? "
                     "AND status = 'approved'", (t.id, tag_id))
        conn.execute("UPDATE zap_configs SET status = 'approved', approved_at = ?, approved_by = ? WHERE id = ?",
                     (now, actor, config_id))
        db.audit(conn, actor, "zap.approve", target=t.name, config=config_id, sha256=prop["sha256"])
    return config(db, t, config_id)


def approved_yaml(db: dbmod.Database, t: tmod.Target) -> tuple[str, dict]:
    """The approved plan of the selected tag, after its hash is checked."""
    r = current(db, t, "approved")
    if not r:
        raise ZapError("no approved ZAP plan for this tag: generate one and approve it first")
    if _sha(r["yaml"]) != r["sha256"]:
        raise ZapError("the approved plan does not match its recorded hash; generate and approve it again")
    return r["yaml"], r


def diff(old: str, new: str, old_label: str, new_label: str) -> list[tuple[str, str]]:
    """Unified diff lines as (kind, text): kind is add, del, hunk, head or ctx."""
    out = []
    for line in difflib.unified_diff(old.splitlines(), new.splitlines(), old_label, new_label, n=3, lineterm=""):
        if line.startswith(("+++", "---")):
            kind = "head"
        elif line.startswith("@@"):
            kind = "hunk"
        elif line.startswith("+"):
            kind = "add"
        elif line.startswith("-"):
            kind = "del"
        else:
            kind = "ctx"
        out.append((kind, line))
    return out


def baseline(cfg: Config, db: dbmod.Database, t: tmod.Target) -> tuple[str, str]:
    """(text, label) of the approved plan a new proposal would replace; ("", "") when none."""
    r = current(db, t, "approved")
    if r:
        return r["yaml"], f"approved #{r['id']} ({r['approved_at']}, {r['approved_by']})"
    return "", ""
