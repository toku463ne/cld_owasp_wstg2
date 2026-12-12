"""Session-cookie attribute scan across discovered paths, for WSTG-SESS-02.

The anonymous cookie sample (session-token-samples) hits only the top page, and the
authenticated HAR (har-browse) holds only the cookies set on the pages the tester walked.
A cookie set on a path neither of those touched - for example a Classic ASP
`ASPSESSIONID...` issued by `/cyber/` on a mixed ASP.NET + Classic ASP site - was then
never judged. This fills that gap: it takes the distinct same-host paths the crawl and the
capture found, requests each once WITHOUT cookies (so each response can set a fresh
anonymous cookie), and judges every session / authentication cookie's Set-Cookie
attributes with the same rules as `wstg-har cookies`.

GET only, no cookies sent, only the host of --base contacted, redirects not followed. The
values of the cookies are never printed - only the attribute verdict (Secure, HttpOnly,
SameSite, scope) per cookie name and the path it was set on.

    wstg-cookies --base URL [--katana DIR] [--har DIR] [--max N] [--pause S]
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import entrypoints as ep
from . import har as harmod

DEFAULT_MAX = 25         # distinct paths requested (one GET each)

# Paths more likely to set a session cookie than a plain content page: ranked first so the
# cap favours them. A Classic ASP / login / account path is exactly the gap this covers.
_PRIORITY_RE = re.compile(
    r"\.(asp|aspx|jsp|php|do|cgi)(\?|$)|/(cyber|login|signin|sign-in|logon|account|myaccount|"
    r"auth|session|member|portal|admin|secure|user)(/|\?|$)", re.I)


@dataclass
class CookieObs:
    """Set-Cookie attributes seen for one cookie name (aggregated across paths)."""
    sets: list = field(default_factory=list)       # flag set per Set-Cookie
    samesites: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    domain: bool = False
    seen_on: list = field(default_factory=list)    # request paths that set it


def _parse_set_cookie(value: str):
    """(name, flag set, samesite value, path value, has Domain) of one Set-Cookie header,
    the same shape har._cookie_detail yields per HAR entry."""
    parts = [x.strip() for x in str(value).split(";")]
    name = parts[0].split("=", 1)[0].strip()
    flags, samesite, path, has_domain = set(), "", "", False
    for p in parts[1:]:
        k, _, v = p.partition("=")
        kl = k.strip().lower()
        if kl in harmod._COOKIE_FLAGS:
            flags.add(kl)
        if kl == "samesite":
            samesite = v.strip().lower()
        elif kl == "path":
            path = v.strip()
        elif kl == "domain":
            has_domain = True
    return name, flags, samesite, path, has_domain


def candidate_paths(base: str, katana: Path | None, har: Path | None) -> list[str]:
    """Distinct same-host request paths from the crawl and the capture, root first, then
    cookie-likely paths (login / account / .asp...), then the rest."""
    sp = urlsplit(base)
    host = (sp.hostname or "").lower()
    urls: list[str] = []
    kat = (katana / "katana.txt") if katana else None
    if kat and kat.is_file():
        urls += [ln.split()[0] for ln in kat.read_text(errors="replace").splitlines() if "://" in ln]
    for f in ep._files(har):
        if f.suffix.lower() == ".har":
            for e in harmod._load(f) or []:
                req = e.get("request") or {}
                if str(req.get("method", "")).upper() == "GET":
                    urls.append(str(req.get("url", "")))
    seen, paths = set(), []
    for u in urls:
        p = urlsplit(u)
        if (p.hostname or "").lower() != host:
            continue
        if harmod._STATIC_RE.search(p.path or ""):
            continue
        path = p.path or "/"
        if path in seen:
            continue
        seen.add(path)
        paths.append(path)
    if "/" not in seen:
        paths.insert(0, "/")
    # root first, then priority paths, then the rest, each keeping discovery order
    root = [p for p in paths if p == "/"]
    prio = [p for p in paths if p != "/" and _PRIORITY_RE.search(p)]
    rest = [p for p in paths if p != "/" and not _PRIORITY_RE.search(p)]
    return root + prio + rest


def run(args) -> int:
    base = args.base.rstrip("/")
    sp = urlsplit(base)
    origin, host = f"{sp.scheme}://{sp.netloc}", (sp.hostname or "").lower()
    paths = candidate_paths(base, Path(args.katana) if args.katana else None,
                            Path(args.har) if args.har else None)
    over = max(0, len(paths) - args.max)
    paths = paths[:args.max]

    print(f"# session-cookie attribute scan on {host}; one GET per path, no cookies sent, "
          "redirects not followed, only this host contacted")
    print(f"# {len(paths)} distinct path(s) requested"
          + (f", {over} over the limit of {args.max} (not requested)" if over else ""))
    if not paths:
        print("\n(no path found: collect katana-crawl, or capture har-browse)")
        return 4

    obs: dict[str, CookieObs] = {}
    answered = 0
    for i, path in enumerate(paths):
        if i and args.pause:
            time.sleep(args.pause)
        a = ep.fetch(origin + path)
        if a.status is None:
            print(f"- {path}: no answer ({a.error})")
            continue
        answered += 1
        set_cookies = [(str(h[1])) for h in a.headers if str(h[0]).lower() == "set-cookie"]
        names = []
        for value in set_cookies:
            name, flags, samesite, cpath, has_domain = _parse_set_cookie(value)
            if not name:
                continue
            o = obs.setdefault(name, CookieObs())
            o.sets.append(flags)
            o.samesites.append(samesite)
            o.paths.append(cpath)
            o.domain = o.domain or has_domain
            if path not in o.seen_on:
                o.seen_on.append(path)
            names.append(name)
        tag = (", ".join(sorted(set(names)))) if names else "no Set-Cookie"
        print(f"- {path} [{a.status}]: {tag}")

    if not answered:
        print("\n# verdict: no path answered; nothing judged.")
        return 0

    print("\n-- session / authentication cookies (attribute verdict) --")
    weak = 0
    judged = False
    for name in sorted(obs):
        o = obs[name]
        always = set.intersection(*o.sets)
        ever = set.union(*o.sets)
        if not harmod._is_session_cookie(name, always | ever):
            continue
        judged = True
        bad = harmod._cookie_weaknesses(always, o.samesites, o.paths, o.domain)
        where = ", ".join(o.seen_on[:4]) + (" ..." if len(o.seen_on) > 4 else "")
        if bad:
            weak += 1
            print(f"  {name}: WEAK - {'; '.join(bad)}  (set on {where})")
        else:
            print(f"  {name}: OK - Secure, HttpOnly, SameSite not None, tight scope  (set on {where})")
    if not judged:
        print("  (no session / authentication cookie set by any requested path)")
        print("\n# verdict: no session cookie set anonymously; judge the logged-in "
              "cookies with wstg-har cookies.")
        return 0

    print(f"\n# verdict: {weak} session/authentication cookie(s) with a weak attribute "
          "(WSTG-SESS-02). A missing Secure or HttpOnly on a session cookie is a fail; "
          "0 weak and at least one judged => pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-cookies",
                                 description="Session-cookie attribute scan across discovered paths")
    ap.add_argument("--base", required=True, help="base URL of the target")
    ap.add_argument("--katana", help="katana-crawl evidence folder")
    ap.add_argument("--har", help="har-browse evidence folder")
    ap.add_argument("--max", type=int, default=DEFAULT_MAX, help="most distinct paths to request")
    ap.add_argument("--pause", type=float, default=0.0, help="seconds between requests")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
