"""Client-side resource-manipulation probe for WSTG-CLNT-06 step 2.

WSTG-CLNT-06 asks whether JavaScript builds the URL of a loaded resource (a script, iframe,
image, or a fetch/XHR target) from user-controlled data, so an attacker-controlled location
can be loaded. Step 1 greps the scripts for the dynamic-resource patterns; this drives the
question in a real headless browser: for each page the crawl found it loads the page with an
attacker resource marker (`https://cresmark.test/MARK`, `//cresmark.test/MARK`,
`cresmark.test/MARK`) in the URL fragment and in each existing query parameter, and watches
the browser's network. If the page then makes a request whose URL contains the marker host, a
resource location was built from the input: SUSPECTED-resource-manipulation.

`cresmark.test` is a non-resolving documentation name, so the request fails at DNS and nothing
is actually fetched from a third party - the browser only ATTEMPTS it, which is what proves
the app would load an attacker's location. It reuses a captured session, loads pages read-only
and otherwise contacts only the host of --base. Driving attacker input in a browser is an
active probe (a WAF may flag it), so the send path needs --agree. The per-WSTG judge decides;
a fixed or allow-listed resource location is a pass. A JSONP callback parameter that reflects
into script is a strong lead - confirm it by hand.

    wstg-cres --base URL [--katana DIR] [--har DIR] (--list | --all | --request N ...)
              [--agree] [--proxy URL] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import domxss as domxssmod

MARKER_HOST = "cresmark.test"
_PAYLOAD_SHAPES = ("https://{h}/{m}", "//{h}/{m}", "{h}/{m}")


def _payloads(mark: str) -> list[str]:
    return [s.format(h=MARKER_HOST, m=mark) for s in _PAYLOAD_SHAPES]


def _drive(url: str, state: dict | None, proxy: str, marker: str, timeout_ms: int = 12000) -> dict:
    """Load `url` headless and report requests whose URL contains the marker host. Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"loaded": False, "hits": [], "error": f"Playwright not installed ({e})"}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            hits: list[str] = []
            page = ctx.new_page()
            page.on("request", lambda r: hits.append(r.url) if marker in r.url else None)
            page.on("dialog", lambda d: d.dismiss())
            try:
                page.goto(url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(1000)
            finally:
                ctx.close()
                browser.close()
            return {"loaded": True, "hits": hits, "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"loaded": False, "hits": [], "error": str(e).splitlines()[0]}


@dataclass
class Finding:
    target: domxssmod.Target
    verdict: str                 # SUSPECTED-resource-manipulation | clean | error
    detail: str
    sent: int = 0


def probe(target, mark, state, proxy, pause, should_stop, drive=_drive) -> Finding:
    sent, ok, err = 0, 0, ""
    for p in _payloads(mark):
        if should_stop():
            break
        if pause and sent:
            time.sleep(pause)
        r = drive(domxssmod._with_payload(target, p), state, proxy, MARKER_HOST)
        sent += 1
        if r.get("error"):
            err = r["error"]
            continue
        ok += 1
        if r.get("hits"):
            where = r["hits"][0].split("?")[0]
            return Finding(target, "SUSPECTED-resource-manipulation", f"loaded attacker resource: {where}", sent)
    if err and not ok:
        return Finding(target, "error", err, sent)
    return Finding(target, "clean", "no request to the attacker host", sent)


def run(args, drive=_drive) -> int:
    import secrets
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    cands = domxssmod.candidates(base, Path(args.katana) if args.katana else None, args.max)
    state, role = domxssmod._state_from_har(base, Path(args.har) if args.har else None)
    proxy = args.proxy or os.environ.get("http_proxy", "")

    print(f"# resource-manipulation probe (WSTG-CLNT-06) on {host}; {len(cands)} target(s) x "
          f"{len(_PAYLOAD_SHAPES)} payloads" + (f"; session {role}" if role else "; anonymous")
          + f"; headless browser; marker host {MARKER_HOST} (non-resolving)")

    if args.list:
        for i, c in enumerate(cands, 1):
            print(f"{i}\t{c.where}\t{c.url}")
        if not cands:
            print("(no page found; collect katana-crawl first)")
        return 0

    chosen = set(range(1, len(cands) + 1)) if args.all else set(args.request)
    if args.all and not chosen:
        print("\n# nothing to probe: no candidate found in the crawl/HAR (see --list).", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    if any(not 1 <= n <= len(cands) for n in chosen):
        print(f"--request out of range 1..{len(cands)} (run --list)", file=sys.stderr)
        return 2
    if not args.agree:
        print("this drives attacker input in a browser (a WAF may flag it); pass --agree", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    mark = "cres" + secrets.token_hex(3)
    suspected = errored = 0
    for pos, n in enumerate(sorted(chosen), 1):
        if should_stop():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        c = cands[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe(c, mark, state, proxy, args.pause, should_stop, drive)
        print(f"\n[{pos}/{len(chosen)}] #{n} {c.where} {c.url}", flush=True)
        if f.verdict == "SUSPECTED-resource-manipulation":
            suspected += 1
        elif f.verdict == "error":
            errored += 1
        print(f"    => {f.verdict}: {f.detail} [{f.sent} loads]", flush=True)

    if errored and not suspected and errored == len(chosen):
        print("\n# every load errored (browser/launch problem); verdict unknown.", file=sys.stderr)
        return 4
    print(f"\n# verdict: {suspected} resource-manipulation lead(s). The WSTG-CLNT-06 judge decides; a fixed or "
          "allow-listed resource location is a pass. A JSONP callback that reflects into script is a strong lead.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-cres", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (the pages to load)")
    ap.add_argument("--har", help="har-browse evidence version folder (for the authenticated session)")
    ap.add_argument("--list", action="store_true", help="list the targets, load nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based target to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every target")
    ap.add_argument("--max", type=int, default=domxssmod.MAX_PAGES, help="pages at most")
    ap.add_argument("--proxy", help="HTTP proxy for the browser (default: $http_proxy)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between loads")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (it drives attacker input in a browser)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
