"""DOM-based XSS probe for WSTG-CLNT-01 / CLNT-02 step 2.

Step 1 greps the client scripts for source-to-sink patterns. This drives a marker payload
from a client-side source into a sink in a real headless browser: for each page the crawl
found it loads the page with the payload in the fragment (`#...`, the classic DOM-XSS
source) and in each existing query parameter, and checks whether the payload executed - a
window marker set by an `onerror`/`onload` handler or by a hooked `alert`/`confirm`/`prompt`.
If it fired, a client-side source reached a JavaScript execution sink: SUSPECTED-dom-xss.

The payloads set a harmless window flag (or pop a dialog that is dismissed); nothing is
exfiltrated. It reuses a captured session (so authenticated DOM code runs), loads pages read
-only, and contacts only the host of --base. Driving a real XSS payload is an active probe,
so the send path needs --agree. The per-WSTG judge decides; input that cannot reach a sink,
or is encoded before it does, is a pass. A reflected (server-side) hit belongs to
WSTG-INPV-01 / reflection-check; this is specifically the client-side source-to-sink path.

    wstg-domxss --base URL [--katana DIR] [--har DIR] (--list | --all | --request N ...)
                [--agree] [--proxy URL] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import contextlib
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import entrypoints as ep
from . import har as harmod

MAX_PAGES = 15
MARK = "__wstgdom"

# Each sets window.__wstgdom when it reaches a sink (innerHTML/document.write/eval/href).
_PAYLOADS = [
    f"<img src=x onerror=window.{MARK}=1>",
    f'"><img src=x onerror=window.{MARK}=1>',
    f"<svg onload=window.{MARK}=1>",
    f"';window.{MARK}=1;//",
    f"javascript:window.{MARK}=1",
]

_INIT = (f"window.{MARK}=0;"
         f"['alert','confirm','prompt'].forEach(function(f){{window[f]=function(){{window.{MARK}=1;return true}}}});")


# Static assets a browser DOM / resource / framing probe has no reason to drive: the crawl
# lists many of them first, so taking the crawl in file order fills the cap with .js/.css
# and the real pages are cut. These are skipped, and parameterised pages are kept first.
_STATIC_RE = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|otf|eot|"
    r"mp4|webm|mp3|wav|ogg|pdf|zip|gz|swf)$", re.I)


def _is_static(path: str) -> bool:
    return bool(_STATIC_RE.search(path or ""))


def _pages_from_katana(base: str, katana: Path | None, cap: int) -> list[str]:
    sp = urlsplit(base.rstrip("/"))
    origin = f"{sp.scheme}://{sp.netloc}"
    if not katana:
        return [origin + "/"]
    try:
        lines = (katana / "katana.txt").read_text(errors="replace").splitlines()
    except OSError:
        return [origin + "/"]
    withparam, plain, seen = [], [], {("/", ())}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        u = urlsplit(line)
        if u.scheme in ("http", "https") and u.netloc and u.netloc != sp.netloc:
            continue
        path = u.path or "/"
        if _is_static(path):               # a static asset drives no client-side sink
            continue
        params = tuple(sorted(n for n, _ in parse_qsl(u.query)))
        key = (harmod._template(path), params)
        if key in seen:
            continue
        seen.add(key)
        url = urlunsplit((sp.scheme, sp.netloc, path, u.query, ""))
        (withparam if params else plain).append(url)
    # The origin root first, then parameterised pages (a URL parameter is the usual DOM-XSS /
    # redirect source), then the remaining pages, so the useful ones survive a small cap.
    return ([origin + "/"] + withparam + plain)[:cap]


@dataclass
class Target:
    url: str
    where: str          # "fragment" or "param:name"


def candidates(base: str, katana: Path | None, cap: int = MAX_PAGES) -> list[Target]:
    out = []
    for page in _pages_from_katana(base, katana, cap):
        out.append(Target(page, "fragment"))
        sp = urlsplit(page)
        for name, _ in parse_qsl(sp.query, keep_blank_values=True):
            out.append(Target(page, f"param:{name}"))
    return out


def _with_payload(target: Target, payload: str) -> str:
    sp = urlsplit(target.url)
    if target.where == "fragment":
        return urlunsplit((sp.scheme, sp.netloc, sp.path, sp.query, payload))
    name = target.where.split(":", 1)[1]
    pairs = [(n, payload if n == name else v) for n, v in parse_qsl(sp.query, keep_blank_values=True)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(pairs, quote_via=quote), ""))


def _drive(url: str, state: dict | None, proxy: str, timeout_ms: int = 12000) -> dict:
    """Load `url` headless and report whether the marker fired. Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"fired": False, "error": f"Playwright not installed ({e})"}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            ctx.add_init_script(_INIT)
            page = ctx.new_page()
            page.on("dialog", lambda d: d.dismiss())
            try:
                page.goto(url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(900)
                fired = bool(page.evaluate(f"window.{MARK}"))
            finally:
                ctx.close()
                browser.close()
            return {"fired": fired, "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"fired": False, "error": str(e).splitlines()[0]}


def _sync_playwright():
    """The Playwright entry point, as a seam tests replace with a fake browser."""
    from playwright.sync_api import sync_playwright
    return sync_playwright


@contextlib.contextmanager
def _browser_session(proxy: str, state: dict | None):
    """Yield a drive(url, ...) callable backed by ONE chromium kept open for the whole run.

    _drive() launches and tears down a browser per payload, which on a site with dozens of
    targets x five payloads means hundreds of chromium start-ups - most of a run's wall clock,
    and the reason the collection timed out. The marker (`window.__wstgdom`) is reset by the
    `_INIT` init script on every navigation, so one reused page isolates loads just as well.
    On any launch failure the callable reports the error per load (verdict stays unknown)."""
    try:
        sync_playwright = _sync_playwright()
    except ImportError as e:
        yield lambda *a, **k: {"fired": False, "error": f"Playwright not installed ({e})"}
        return
    try:
        pw = sync_playwright().start()
    except Exception as e:   # noqa: BLE001
        yield lambda *a, **k: {"fired": False, "error": str(e).splitlines()[0]}
        return
    browser = ctx = None
    try:
        browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
        ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
        ctx.add_init_script(_INIT)
        page = ctx.new_page()
        page.on("dialog", lambda d: d.dismiss())
    except Exception as e:   # noqa: BLE001 - launch/context failure: error every load, do not crash
        msg = str(e).splitlines()[0]
        for c in (ctx, browser):
            if c is not None:
                try:
                    c.close()
                except Exception:   # noqa: BLE001
                    pass
        try:
            pw.stop()
        except Exception:   # noqa: BLE001
            pass
        yield lambda *a, **k: {"fired": False, "error": msg}
        return

    def drive(url: str, _state=None, _proxy=None, timeout_ms: int = 12000) -> dict:
        try:
            page.goto(url, wait_until="load", timeout=timeout_ms)
            page.wait_for_timeout(900)
            return {"fired": bool(page.evaluate(f"window.{MARK}")), "error": ""}
        except Exception as e:   # noqa: BLE001 - one bad load errors; the page stays up for the next
            return {"fired": False, "error": str(e).splitlines()[0]}

    try:
        yield drive
    finally:
        for c in (ctx, browser):
            if c is not None:
                try:
                    c.close()
                except Exception:   # noqa: BLE001
                    pass
        try:
            pw.stop()
        except Exception:   # noqa: BLE001
            pass


@dataclass
class Finding:
    target: Target
    verdict: str                 # SUSPECTED-dom-xss | clean | error
    detail: str
    sent: int = 0


def probe(target: Target, state, proxy, pause, should_stop, drive=_drive) -> Finding:
    sent, ok, err = 0, 0, ""
    for p in _PAYLOADS:
        if should_stop():
            break
        if pause and sent:
            time.sleep(pause)
        r = drive(_with_payload(target, p), state, proxy)
        sent += 1
        if r.get("error"):
            err = r["error"]
            continue
        ok += 1
        if r.get("fired"):
            return Finding(target, "SUSPECTED-dom-xss", f"payload executed: {p}", sent)
    if err and not ok:
        return Finding(target, "error", err, sent)
    return Finding(target, "clean", "no payload reached a sink", sent)


def _state_from_har(base: str, har: Path | None):
    if not har:
        return None, ""
    for r, st in ep.read_har(ep.Inventory(base.rstrip("/") + "/"), har):
        if not harmod._ANON_ROLE_RE.match(r):
            return st, r
    return None, ""


def run(args, drive=_drive) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    cands = candidates(base, Path(args.katana) if args.katana else None, args.max)
    state, role = _state_from_har(base, Path(args.har) if args.har else None)
    proxy = args.proxy or os.environ.get("http_proxy", "")

    print(f"# DOM-XSS probe (WSTG-CLNT-01/02) on {host}; {len(cands)} target(s) x {len(_PAYLOADS)} payloads"
          + (f"; session {role}" if role else "; anonymous") + "; headless browser")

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
        print("this drives a real XSS payload in a browser (a WAF may flag it); pass --agree", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    # One chromium for the whole run (see _browser_session) instead of a fresh launch per
    # payload - that per-load start-up is what timed the collection out. A test that injects
    # its own driver keeps it; the default driver is pooled.
    session = _browser_session(proxy, state) if drive is _drive else contextlib.nullcontext(drive)

    suspected = errored = 0
    with session as drv:
        for pos, n in enumerate(sorted(chosen), 1):
            if should_stop():
                print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
                break
            c = cands[n - 1]
            if args.pause and pos > 1:
                time.sleep(args.pause)
            f = probe(c, state, proxy, args.pause, should_stop, drv)
            print(f"\n[{pos}/{len(chosen)}] #{n} {c.where} {c.url}", flush=True)
            if f.verdict == "SUSPECTED-dom-xss":
                suspected += 1
            elif f.verdict == "error":
                errored += 1
            print(f"    => {f.verdict}: {f.detail} [{f.sent} loads]", flush=True)

    if errored and not suspected and errored == len(chosen):
        print(f"\n# every load errored (browser/launch problem); verdict unknown.", file=sys.stderr)
        return 4
    print(f"\n# verdict: {suspected} DOM-XSS lead(s). The WSTG-CLNT-01/02 judge decides; input that cannot reach a "
          "sink, or is encoded first, is a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-domxss", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (the pages to load)")
    ap.add_argument("--har", help="har-browse evidence version folder (for the authenticated session)")
    ap.add_argument("--list", action="store_true", help="list the targets, load nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based target to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every target")
    ap.add_argument("--max", type=int, default=MAX_PAGES, help="pages at most")
    ap.add_argument("--proxy", help="HTTP proxy for the browser (default: $http_proxy)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between loads")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (it drives a real XSS payload)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
