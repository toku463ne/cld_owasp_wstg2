r"""Open-redirect probe for WSTG-CLNT-04 step 2.

Step 1 greps the crawl for redirect-controlling parameters (next, url, return, ...). This
puts an external marker host into each such input and reports where it comes back:

  Location header on a 30x   -> SUSPECTED-open-redirect (server-side redirect off-site)
  <meta http-equiv=refresh>  -> SUSPECTED-open-redirect (meta refresh off-site)
  a JS navigation sink        -> SUSPECTED-open-redirect (location/assign/replace/window.open)
  anywhere else in the body   -> reflected (confirm the client-side navigation in a browser)

It tries the usual bypass shapes for each input (//marker, https://marker, https:marker,
/\marker, \marker, \\marker, an encoded //marker) with a benign non-resolving marker host, so nothing actually
navigates off-site. It does NOT follow redirects (it reads the Location), reuses the
request's captured session, and contacts only the host of --base. Sending crafted values is
an active probe, so the send path needs --agree. The per-WSTG judge decides; a target that
is allow-listed or kept relative is a pass.

    wstg-redir --base URL [--katana DIR] [--har DIR] [--arjun DIR] (--list | --all | --request N ...)
               [--agree] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import os
import re
import ssl
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from . import inject as injmod
from .forge import Req, _set

MAX_TARGETS = 40
MARKER = "wstg-redirect.example"

_REDIR_NAMES = re.compile(
    r"^(next|url|uri|return|returnto|returnurl|redirect|redirect_uri|redirecturl|redir|dest|"
    r"destination|continue|goto|go|target|forward|callback|r|u|out|link|to|from)$", re.I)

_PAYLOADS = [
    f"//{MARKER}/",
    f"https://{MARKER}/",
    f"https:{MARKER}",
    f"/\\{MARKER}",
    f"\\{MARKER}",            # bare backslash: browsers fold \ to / (Tokumaru 4.7)
    f"\\\\{MARKER}",          # double backslash, treated like //
    f"/%2f%2f{MARKER}",
    f"////{MARKER}/",
]


def _ctx() -> ssl.SSLContext:
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None            # do not follow; the 30x is raised as HTTPError and read below


@dataclass
class Answer:
    status: int | None
    location: str = ""
    body: str = ""


def _fetch(url: str, cookie: str, data: bytes | None, method: str | None) -> Answer:
    proxy = os.environ.get(f"{url.split(':', 1)[0].lower()}_proxy", "")
    opener = urllib.request.build_opener(
        _NoRedirect,
        urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}),
        urllib.request.HTTPSHandler(context=_ctx()))
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"))
    if cookie:
        req.add_header("Cookie", cookie)
    req.add_header("User-Agent", "wstg-redir/1.0")
    try:
        with opener.open(req, timeout=15) as resp:
            return Answer(resp.status, resp.headers.get("Location", ""),
                          resp.read(65536).decode("latin-1", "replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(65536).decode("latin-1", "replace")
        except OSError:
            pass
        return Answer(e.code, e.headers.get("Location", "") if e.headers else "", body)
    except (urllib.error.URLError, OSError, ValueError):
        return Answer(None)


def candidates(base: str, katana: Path | None, har: Path | None, cap: int = MAX_TARGETS,
               arjun: Path | None = None, zap: Path | None = None) -> list[tuple[Req, str]]:
    out, seen = [], set()
    for r in injmod.gather(base, katana, har, arjun, zap):
        for name in r.names:
            if not _REDIR_NAMES.match(name):
                continue
            key = (r.method, r.template, name)
            if key not in seen:
                seen.add(key)
                out.append((r, name))
            if len(out) >= cap:
                return out
    return out


def _url_with(r: Req, name: str, value: str) -> tuple[str, bytes | None]:
    query, body_params = list(r.query), list(r.body_params)
    in_body = any(n == name for n, _ in body_params)
    if in_body:
        body_params, _ = _set(body_params, name, value)
    else:
        query, _ = _set(query, name, value)
    sp = urlsplit(r.url)
    url = urlunsplit((sp.scheme, sp.netloc, sp.path,
                      urlencode(query, quote_via=quote) if query else "", ""))
    data = urlencode(body_params, quote_via=quote).encode() if (in_body and body_params) else None
    return url, data


_JS_SINK = re.compile(
    r"(?:location(?:\.href|\.assign\s*\(|\.replace\s*\()?|window\.open\s*\(|document\.location)"
    r"\s*=?\s*[\"'`][^\"'`]*" + re.escape(MARKER), re.I)
_META = re.compile(r"<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*" + re.escape(MARKER), re.I)


def _classify(a: Answer) -> tuple[str, str]:
    if a.location and MARKER in a.location:
        return "SUSPECTED-open-redirect", f"Location: {a.location[:80]}"
    body = a.body or ""
    m = _META.search(body)
    if m:
        return "SUSPECTED-open-redirect", f"meta-refresh: {m.group(0)[:80]}"
    m = _JS_SINK.search(body)
    if m:
        return "SUSPECTED-open-redirect", f"js-sink: {m.group(0)[:80]}"
    if MARKER in body:
        return "reflected", "the marker is reflected (confirm the client-side navigation in a browser)"
    return "clean", ""


@dataclass
class Finding:
    request: Req
    name: str
    verdict: str
    detail: str
    sent: int = 0


def probe(r: Req, name: str, pause: float, should_stop) -> Finding:
    hits, reflected, sent = [], "", 0
    for p in _PAYLOADS:
        if should_stop():
            break
        if pause and sent:
            time.sleep(pause)
        url, data = _url_with(r, name, p)
        a = _fetch(url, r.cookie, data, r.method)
        sent += 1
        if a.status is None:
            continue
        verdict, where = _classify(a)
        if verdict == "SUSPECTED-open-redirect":
            hits.append(f"{p} -> {where}")
        elif verdict == "reflected":
            reflected = reflected or f"{p} -> {where}"
    if hits:
        return Finding(r, name, "SUSPECTED-open-redirect", "; ".join(hits[:4]), sent)
    if reflected:
        return Finding(r, name, "reflected", reflected, sent)
    return Finding(r, name, "clean", "the external marker was not used as a redirect target", sent)


def run(args) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    cands = candidates(base, Path(args.katana) if args.katana else None,
                       Path(args.har) if args.har else None, args.max,
                       Path(args.arjun) if args.arjun else None,
                       Path(args.zap) if getattr(args, "zap", None) else None)

    print(f"# open-redirect probe (WSTG-CLNT-04) on {host}; {len(cands)} redirect input(s) x "
          f"{len(_PAYLOADS)} payloads; marker {MARKER}; redirects not followed")

    if args.list:
        for i, (r, name) in enumerate(cands, 1):
            print(f"{i}\t{r.method}\t{r.template}\t{name}")
        if not cands:
            print("(no redirect-controlling parameter found in the crawl/HAR)")
        return 0

    chosen = set(range(1, len(cands) + 1)) if args.all else set(args.request)
    if args.all and not chosen:
        print("\n# verdict: 0 redirect inputs; nothing to probe. The crawl/HAR has no "
              "redirect-controlling parameter.", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    if any(not 1 <= n <= len(cands) for n in chosen):
        print(f"--request out of range 1..{len(cands)} (run --list)", file=sys.stderr)
        return 2
    if not args.agree:
        print("this sends crafted redirect values (a WAF may flag them); pass --agree", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    suspected = 0
    for pos, n in enumerate(sorted(chosen), 1):
        if should_stop():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        r, name = cands[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe(r, name, args.pause, should_stop)
        print(f"\n[{pos}/{len(chosen)}] #{n} {r.method} {r.template} ({name})", flush=True)
        if f.verdict == "SUSPECTED-open-redirect":
            suspected += 1
        print(f"    => {f.verdict}: {f.detail} [{f.sent} requests]", flush=True)

    print(f"\n# verdict: {suspected} open-redirect lead(s). A `reflected` result needs a browser to confirm the "
          "client-side navigation; the WSTG-CLNT-04 judge decides. An allow-listed or relative target is a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-redir", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder")
    ap.add_argument("--har", help="har-browse evidence version folder")
    ap.add_argument("--arjun", help="hidden-params evidence version folder (optional): Arjun\'s hidden parameters")
    ap.add_argument("--zap", help="zap-report evidence version folder (optional): the requests ZAP found")
    ap.add_argument("--list", action="store_true", help="list the redirect inputs, send nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based input to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every redirect input")
    ap.add_argument("--max", type=int, default=MAX_TARGETS, help="redirect inputs at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (it sends crafted values)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
