"""Clickjacking frameability confirmation for WSTG-CLNT-09 step 3.

Steps 1-2 read the framing headers (X-Frame-Options / CSP frame-ancestors) from the root
response and from every page in the HAR (`wstg-har frame`). This confirms the header verdict
in a real browser: for each crawled page it builds a clickjacking PoC - a cross-origin page
that frames the target in an <iframe> - loads it headless, and checks whether the target
actually rendered inside the frame. A browser also enforces frame-ancestors and catches JS
frame-busting that a header grep cannot, so a page that frames here is genuinely clickjackable.

  FRAMED          the target rendered inside the cross-origin frame - clickjackable (a fail
                  candidate when the page has a state-changing action);
  framing-denied  the browser refused to frame it (X-Frame-Options / frame-ancestors, or
                  frame-busting).

The PoC for each FRAMED page is printed so it can be saved in clickjacking-tests. It loads
pages read-only, reuses the captured session, and contacts only the host of --base; it changes
nothing, so it needs no --agree. Whether a FRAMED page carries a sensitive, state-changing
action - and so has real impact - is the manual call the WSTG-CLNT-09 judge (step 4) makes.

    wstg-clickjack --base URL [--katana DIR] [--har DIR] (--list | --all | --request N ...)
                   [--proxy URL] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import domxss as domxssmod


def poc_html(target_url: str) -> str:
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Clickjacking PoC</title></head>"
        "<body style='font-family:sans-serif'>"
        "<h3>WSTG-CLNT-09 clickjacking PoC</h3>"
        "<p>If the target page appears framed below, it can be overlaid and clickjacked.</p>"
        f"<iframe src=\"{target_url}\" width=\"980\" height=\"640\" "
        "style=\"opacity:0.6;border:2px solid red\"></iframe></body></html>"
    )


def _norm(u: str) -> str:
    sp = urlsplit(u)
    return urlunsplit((sp.scheme, sp.netloc, sp.path.rstrip("/") or "/", sp.query, "")).lower()


def _drive(target_url: str, state: dict | None, proxy: str, timeout_ms: int = 12000) -> dict:
    """Frame `target_url` from a cross-origin PoC headless; report whether it rendered. Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"framed": False, "blocked": "", "error": f"Playwright not installed ({e})"}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            page = ctx.new_page()
            blocked = []
            page.on("console", lambda m: blocked.append(m.text) if _is_frame_block(m.text) else None)
            try:
                page.goto("about:blank", timeout=timeout_ms)       # opaque, cross-origin to the target
                page.set_content(poc_html(target_url), wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(1200)
                want = _norm(target_url)
                framed = any(f != page.main_frame and _norm(f.url) == want for f in page.frames)
            finally:
                ctx.close()
                browser.close()
            return {"framed": framed, "blocked": "; ".join(blocked[:2]), "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"framed": False, "blocked": "", "error": str(e).splitlines()[0]}


def _is_frame_block(text: str) -> bool:
    t = text.lower()
    return "x-frame-options" in t or "frame-ancestors" in t or "refused to display" in t or "refused to frame" in t


def _pages(base: str, katana: Path | None, cap: int) -> list[str]:
    seen, out = set(), []
    for page in domxssmod._pages_from_katana(base, katana, cap * 2):
        sp = urlsplit(page)
        key = sp.path.rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        out.append(urlunsplit((sp.scheme, sp.netloc, sp.path, "", "")))   # drop query for framing
        if len(out) >= cap:
            break
    return out


@dataclass
class Finding:
    url: str
    verdict: str          # FRAMED | framing-denied | error
    detail: str


def run(args, drive=_drive) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    pages = _pages(base, Path(args.katana) if args.katana else None, args.max)
    state, role = domxssmod._state_from_har(base, Path(args.har) if args.har else None)
    proxy = args.proxy or os.environ.get("http_proxy", "")

    print(f"# clickjacking confirmation (WSTG-CLNT-09) on {host}; {len(pages)} page(s)"
          + (f"; session {role}" if role else "; anonymous") + "; headless browser")

    if args.list:
        for i, u in enumerate(pages, 1):
            print(f"{i}\t{u}")
        if not pages:
            print("(no page found; collect katana-crawl first)")
        return 0

    chosen = set(range(1, len(pages) + 1)) if args.all else set(args.request)
    if args.all and not chosen:
        print("\n# nothing to probe: no page found in the crawl/HAR (see --list).", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    if any(not 1 <= n <= len(pages) for n in chosen):
        print(f"--request out of range 1..{len(pages)} (run --list)", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None
    framed_findings, errors = [], 0
    for pos, n in enumerate(sorted(chosen), 1):
        if stop and stop.is_file():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        url = pages[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        r = drive(url, state, proxy)
        if r.get("error"):
            errors += 1
            verdict, detail = "error", r["error"]
        elif r.get("framed"):
            verdict, detail = "FRAMED", "rendered inside a cross-origin frame"
            framed_findings.append(url)
        else:
            verdict, detail = "framing-denied", (r.get("blocked") or "the browser refused to frame it")
        print(f"[{pos}/{len(chosen)}] {url}: {verdict}  ({detail})", flush=True)

    if errors and errors == len(chosen):
        print("\n# every page errored (browser/launch problem); verdict unknown.", file=sys.stderr)
        return 4
    if framed_findings:
        print(f"\n# SUSPECTED-clickjacking: {len(framed_findings)} page(s) rendered inside a cross-origin frame. "
              "PoC for each (save in clickjacking-tests, then judge whether the page has a state-changing action):")
        for u in framed_findings:
            print(f"\n## PoC for {u}\n{poc_html(u)}")
    else:
        print("\n# no page rendered inside a cross-origin frame (framing denied everywhere tested).")
    print("\n# The WSTG-CLNT-09 judge (step 4) decides; a FRAMED page matters when it carries a sensitive, "
          "state-changing action.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-clickjack", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (the pages to frame)")
    ap.add_argument("--har", help="har-browse evidence version folder (for the authenticated session)")
    ap.add_argument("--list", action="store_true", help="list the pages, frame none")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based page to test (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="test every page")
    ap.add_argument("--max", type=int, default=domxssmod.MAX_PAGES, help="pages at most")
    ap.add_argument("--proxy", help="HTTP proxy for the browser (default: $http_proxy)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between pages")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
