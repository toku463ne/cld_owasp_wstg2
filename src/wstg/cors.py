"""CORS configuration probe for WSTG-CLNT-07 step 2.

WSTG-CLNT-07 asks whether CORS headers let an untrusted origin read authenticated responses.
Step 1 is a single marker-origin curl on the root; this probes every endpoint from the crawl
and capture with several crafted Origins and reads the actual response's CORS headers, per
endpoint:

  reflects-origin+creds  the server echoes a sent untrusted Origin into
                         Access-Control-Allow-Origin AND sets Access-Control-Allow-Credentials:
                         true - another site can read authenticated data (a fail);
  null+creds             Access-Control-Allow-Origin: null with credentials: true (a sandboxed
                         iframe can reach it - a fail);
  reflects-origin        an untrusted Origin is echoed but without credentials (data is
                         readable but not authenticated - review);
  wildcard               Access-Control-Allow-Origin: * (no credentials possible - weaker, but
                         review the allowed origins);
  ok                     no untrusted origin is allowed.

It sends only safe GET requests (reading response headers), reusing the captured session so
authenticated endpoints answer, and contacts only the host of --base; the crafted origins are
non-resolving documentation names. It changes nothing, so it needs no --agree. The per-WSTG
judge decides; only trusted origins, and no credentialed wildcard/reflection, is a pass.
Preflight-only differences (OPTIONS) and reading the actual sensitive data stay a manual check.

    wstg-cors --base URL [--katana DIR] [--har DIR] (--list | --all) [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit, urlunsplit

from . import entrypoints as ep
from . import reflect as reflmod
from . import domxss as domxssmod

MAX_ENDPOINTS = 30


def _origins(host: str, rnd: str) -> list[tuple[str, str]]:
    """(label, Origin header value) - all untrusted / non-resolving."""
    return [
        ("arbitrary", f"https://cors{rnd}.example"),
        ("null", "null"),
        ("host-substring", f"https://{host}.cors{rnd}.example"),   # catches naive substring/suffix checks
    ]


def _header(answer, name: str) -> str:
    name = name.lower()
    for k, v in (answer.headers or []):
        if k.lower() == name:
            return v.strip()
    return ""


def classify(answer, sent_origin: str) -> str:
    """Verdict for one (endpoint, origin) response."""
    acao = _header(answer, "access-control-allow-origin")
    creds = _header(answer, "access-control-allow-credentials").lower() == "true"
    if not acao:
        return "ok"
    if acao == "*":
        return "wildcard"
    if acao == sent_origin or (sent_origin == "null" and acao.lower() == "null"):
        if sent_origin == "null":
            return "null+creds" if creds else "null-allowed"
        return "reflects-origin+creds" if creds else "reflects-origin"
    return "ok"           # echoes some other (fixed/trusted) origin


_RANK = {"reflects-origin+creds": 5, "null+creds": 5, "reflects-origin": 3, "null-allowed": 3,
         "wildcard": 2, "ok": 0}
DANGER = {"reflects-origin+creds", "null+creds"}


def _worst(verdicts: list[str]) -> str:
    return max(verdicts, key=lambda v: _RANK.get(v, 0)) if verdicts else "ok"


def _endpoints(base: str, katana: Path | None, har: Path | None, cap: int):
    sp = urlsplit(base.rstrip("/"))
    scheme, netloc = sp.scheme, sp.netloc
    get_cands, states = reflmod.candidates(base, katana, har)
    out, seen = [], set()

    def add(url: str):
        u = urlsplit(url)
        key = u.path or "/"
        if key in seen:
            return
        seen.add(key)
        out.append(url)
    for path, pairs in get_cands:
        add(urlunsplit((scheme, netloc, path, urlencode(pairs), "")))
    for page in domxssmod._pages_from_katana(base, katana, cap):
        add(page)
    return out[:cap], states


def run(args) -> int:
    base = args.base.rstrip("/")
    sp = urlsplit(base)
    host, scheme = (sp.hostname or "").lower(), sp.scheme
    katana = Path(args.katana) if args.katana else None
    har = Path(args.har) if args.har else None
    endpoints, states = _endpoints(base, katana, har, args.max)
    cookie, role = reflmod._cookie_for(states, scheme, host) if states else ("", "")

    print(f"# CORS probe (WSTG-CLNT-07) on {host}; {len(endpoints)} endpoint(s)"
          + (f"; session {role}" if role else "; anonymous"))

    if args.list:
        for i, u in enumerate(endpoints, 1):
            print(f"{i}\t{urlsplit(u).path or '/'}")
        if not endpoints:
            print("(no endpoint found; collect katana-crawl / har-browse first)")
        return 0

    if not args.all:
        print("give --all to probe every endpoint (see --list)", file=sys.stderr)
        return 2
    if not endpoints:
        print("no endpoint found; collect katana-crawl / har-browse first", file=sys.stderr)
        return 4

    rnd = secrets.token_hex(3)
    origins = _origins(host, rnd)
    stop = Path(args.stop_file) if args.stop_file else None
    print(f"# crafted Origins: {', '.join(o for _, o in origins)} (all non-resolving). GET only; nothing changes.")
    danger = answered = 0
    for pos, url in enumerate(endpoints, 1):
        if stop and stop.is_file():
            print("# stopped.", flush=True)
            break
        verdicts = []
        for label, origin in origins:
            if stop and stop.is_file():
                break
            if args.pause and verdicts:
                time.sleep(args.pause)
            a = ep.fetch(url, cookie=cookie, extra_headers={"Origin": origin})
            if a.status is not None:
                answered += 1
            verdicts.append((label, classify(a, origin)))
        worst = _worst([v for _, v in verdicts])
        if worst in DANGER:
            danger += 1
        detail = ", ".join(f"{lbl}={v}" for lbl, v in verdicts)
        flag = "  <== DANGER" if worst in DANGER else ""
        print(f"[{pos}/{len(endpoints)}] {urlsplit(url).path or '/'}: {worst}{flag}  ({detail})", flush=True)

    if answered == 0:
        print("\nno endpoint answered; check the scope and the capture.", file=sys.stderr)
        return 4
    if danger:
        print(f"\n# SUSPECTED-cors: {danger} endpoint(s) allow an untrusted origin to read data WITH credentials. "
              "Confirm the response holds sensitive data; that is cross-origin authenticated read.")
    else:
        print("\n# no endpoint reflected an untrusted origin together with credentials (a credentialed wildcard is "
              "impossible; a plain * or a reflected origin without credentials is weaker - still review).")
    print("# The WSTG-CLNT-07 judge (step 3) decides. Check OPTIONS preflight and the actual data by hand if needed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-cors", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence folder (endpoints)")
    ap.add_argument("--har", help="har-browse evidence folder (more endpoints, the session)")
    ap.add_argument("--list", action="store_true", help="list endpoints, send nothing")
    ap.add_argument("--all", action="store_true", help="probe every endpoint")
    ap.add_argument("--max", type=int, default=MAX_ENDPOINTS, help="endpoints at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
