"""Is the session cookie of a ZAP 'session' plan logged in? Checked before ZAP starts.

A plan with the login method 'session' gives ZAP a person's Cookie header through a
`replacer` job; ZAP cannot log in again, so a dead cookie (or a rule that does not reach
the URLs) makes the whole scan run logged out. Before the container starts:

1. Static: the approved plan's replacer rules for the Cookie header must cover the check
   URL and the base URL (no traffic).
2. The check URL - the plan's `loginPageUrl` (a logged-in-only page, such as My Account),
   else the base URL - is fetched twice, with the cookie and without it.
3. Judgement (`judge`):
   - logged out: the answer with the cookie redirects to the login page, or is the same page
     as the anonymous answer while that one is a login page (a login form, the logged-out
     marker or a redirect to the login page); when the anonymous answer is not a login page,
     the logged-out marker alone;
   - logged in: the answer with the cookie differs from the anonymous login page (even if it
     also shows the logged-out marker), or shows the logged-in marker;
   - unknown: anything else (an error, a public page that looks the same either way).

The two requests go through a child process (`python -m wstg.zap_session probe`) with the
job's environment, so the upstream proxy and the origin-direct override (WSTG_RESOLVE) apply
as for the other probes. The cookie reaches the child on stdin only; the child prints
observations (status, length, which markers were seen, similarity), never the bodies or the
cookie.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from urllib.parse import urlsplit

import yaml

CHECK_TIMEOUT = 60          # seconds for the child (two GETs, 10 s timeout each)
SAME_PAGE = 0.9             # line-set similarity above which two answers are "the same page"
_LOGIN_FORM_RE = re.compile(r"""<input\b[^>]*\btype\s*=\s*["']?password\b""", re.I)
_LOGIN_PATH_RE = re.compile(r"(?i)(log[-_]?in|sign[-_]?in|log[-_]?on|auth)")
_VOLATILE_RE = re.compile(r"[0-9a-f]{16,}|\d+", re.I)   # tokens, ids, times: not what tells two pages apart


# ---- what to check ---------------------------------------------------------------------

def check_url(draft: dict, base_url: str) -> str:
    """The logged-in-only page to fetch: the plan's login page (My Account), else the base URL."""
    u = str((draft.get("auth") or {}).get("loginPageUrl") or "").split("#")[0]
    return u or base_url.rstrip("/") + "/"


def cookie_rules(plan_yaml: str) -> list[dict]:
    """The plan's replacer rules that set the Cookie request header."""
    try:
        doc = yaml.safe_load(plan_yaml) or {}
    except yaml.YAMLError:
        return []
    out = []
    for j in doc.get("jobs") or []:
        if not isinstance(j, dict) or j.get("type") != "replacer":
            continue
        for r in j.get("rules") or []:
            if isinstance(r, dict) and str(r.get("matchType", "")).lower() == "req_header" and \
                    str(r.get("matchString", "")).lower() == "cookie":
                out.append(r)
    return out


def rule_gaps(plan_yaml: str, urls: list[str]) -> list[str]:
    """The URLs no Cookie replacer rule of the plan covers (an empty rule URL covers all; a
    regex Python cannot read counts as covering, since it cannot be told)."""
    rules = cookie_rules(plan_yaml)
    gaps = []
    for u in urls:
        ok = False
        for r in rules:
            rx = str(r.get("url") or "")
            if not rx:
                ok = True
                break
            try:
                if re.match(rx, u):
                    ok = True
                    break
            except re.error:
                ok = True
                break
        if not ok:
            gaps.append(u)
    return gaps


# ---- observing one answer (in the child) -----------------------------------------------

def _lines(body: str) -> set[str]:
    return {_VOLATILE_RE.sub("#", s.strip()) for s in body.splitlines() if s.strip()}


def similarity(a: str, b: str) -> float:
    la, lb = _lines(a), _lines(b)
    if not la and not lb:
        return 1.0
    return len(la & lb) / len(la | lb)


def _to_login(status, location: str, url: str, login_page: str) -> bool:
    if not (status and 300 <= status < 400 and location):
        return False
    path = urlsplit(location).path
    lp = urlsplit(login_page).path
    if lp and lp != "/" and path == lp and path != urlsplit(url).path:
        return True
    return bool(_LOGIN_PATH_RE.search(path))


def observe(ans, url: str, markers: dict) -> dict:
    """Facts of one answer (entrypoints.Answer): no body text leaves this function."""
    body = ans.body or ""
    li, lo = markers.get("logged_in") or "", markers.get("logged_out") or ""
    return {"status": ans.status, "error": ans.error or "", "length": len(body),
            "location": ans.location or "",
            "in_marker": bool(li and li in body), "out_marker": bool(lo and lo in body),
            "login_form": bool(_LOGIN_FORM_RE.search(body)),
            "to_login": _to_login(ans.status, ans.location or "", url, markers.get("login_page") or "")}


def probe(url: str, cookie: str, markers: dict, fetch=None) -> dict:
    """Fetch `url` with and without the cookie; observations plus the two answers' similarity."""
    if fetch is None:
        from .entrypoints import fetch
    a, b = fetch(url, cookie=cookie), fetch(url)
    same = a.status == b.status and (a.location or "") == (b.location or "")
    return {"url": url, "with": observe(a, url, markers), "without": observe(b, url, markers),
            "similarity": round(similarity(a.body or "", b.body or ""), 3) if same else 0.0}


# ---- judgement -------------------------------------------------------------------------

def _facts(obs: dict) -> str:
    w, wo = obs["with"], obs["without"]
    def one(o):
        if o["error"]:
            return f"error {o['error']}"
        seen = [n for n, k in (("logged-in marker", "in_marker"), ("logged-out marker", "out_marker"),
                               ("login form", "login_form"), ("redirect to login", "to_login")) if o[k]]
        return f"{o['status']}, {o['length']} bytes" + (f", {' + '.join(seen)}" if seen else "")
    return f"with the cookie: {one(w)}; without: {one(wo)}; similarity {obs.get('similarity', 0.0)}"


def judge(obs: dict, markers: dict) -> dict:
    """{"state": "logged-in" | "logged-out" | "unknown", "reasons": [...]} from `probe`'s output.

    The comparison with the anonymous answer comes first: a page that differs clearly from the
    anonymous login page is logged in even when it also shows the logged-out marker (a site
    can keep a "SIGN IN" text in a header or a hidden block of the logged-in page)."""
    w, wo, sim = obs["with"], obs["without"], obs.get("similarity", 0.0)
    facts = _facts(obs)

    def out(state, why):
        return {"state": state, "reasons": [why, facts]}
    if w["error"] or w["status"] is None:
        return out("unknown", f"no answer with the cookie: {w['error'] or 'no status'}")
    if w["to_login"]:
        return out("logged-out", f"the answer with the cookie redirects to the login page ({w['location']})")
    anon_login = not wo["error"] and (wo["out_marker"] or wo["login_form"] or wo["to_login"])
    if anon_login and sim >= SAME_PAGE:
        return out("logged-out", "the answer with the cookie is the same login page as without it")
    if anon_login:
        return out("logged-in", "without the cookie this is a login page; with it the page differs"
                   + (f" (it also shows {markers.get('logged_out')!r}, so that marker is not reliable)"
                      if w["out_marker"] else ""))
    if w["out_marker"] and not w["in_marker"]:
        return out("logged-out", f"the answer with the cookie shows the logged-out marker {markers.get('logged_out')!r}")
    if w["in_marker"] and not w["out_marker"]:
        return out("logged-in", f"the answer with the cookie shows the logged-in marker {markers.get('logged_in')!r}")
    return out("unknown", "the page is not a login page without the cookie and the markers do not settle it: the "
               "check cannot tell (choose a logged-in-only page as the plan's login page URL, or better markers)")


# ---- the parent side -------------------------------------------------------------------

def _child(url: str, cookie: str, markers: dict, env: dict) -> dict:
    proc = subprocess.run([sys.executable, "-m", "wstg.zap_session", "probe", url, json.dumps(markers)],
                          input=cookie, capture_output=True, text=True, env=env, timeout=CHECK_TIMEOUT)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()[-300:])
    return json.loads(proc.stdout)


def check(plan_row: dict, plan_yaml: str, base_url: str, cookie: str, env: dict, *, scope_ok=None,
          _exec=None) -> dict:
    """The whole check. Returns {"state", "url", "reasons": [...], "observed": {...} | None}.
    `scope_ok(url)` raises when the URL is outside the scope record; `_exec(url, cookie,
    markers, env)` stands in for the child in tests."""
    draft = plan_row["plan"]["draft"]
    a = draft.get("auth") or {}
    markers = {"logged_in": a.get("logged_in_marker", ""), "logged_out": a.get("logged_out_marker", ""),
               "login_page": a.get("loginPageUrl", "")}
    url = check_url(draft, base_url)
    base = base_url.rstrip("/") + "/"
    gaps = rule_gaps(plan_yaml, list(dict.fromkeys([url, base])))
    if gaps:
        return {"state": "logged-out", "url": url, "observed": None,
                "reasons": [f"no Cookie replacer rule of the plan covers {g}: ZAP would send it without the "
                            "session" for g in gaps]}
    try:
        if scope_ok:
            scope_ok(url)
        obs = (_exec or _child)(url, cookie, markers, env)
    except Exception as e:                  # scope refusal, timeout, child failure: cannot tell
        return {"state": "unknown", "url": url, "observed": None, "reasons": [f"the check could not run: {e}"]}
    out = judge(obs, markers)
    out.update(url=url, observed=obs)
    return out


def summary(res: dict) -> str:
    return f"session check {res['state']} at {res['url']}: " + "; ".join(res["reasons"])


def main(argv: list[str] | None = None) -> int:
    """Child entry: probe URL MARKERS_JSON, cookie on stdin; prints the observations as JSON."""
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3 or argv[0] != "probe":
        print("usage: python -m wstg.zap_session probe URL MARKERS_JSON  (cookie on stdin)", file=sys.stderr)
        return 2
    cookie = sys.stdin.read().strip()
    print(json.dumps(probe(argv[1], cookie, json.loads(argv[2]))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
