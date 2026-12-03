"""Cross-site script inclusion confirmation for WSTG-CLNT-13 step 3 (the active half).

The static classifier (`wstg-har xssi`, the xssi-tests evidence) decides from the HAR alone
whether an authenticated JS/JSON endpoint is includable and whether its auth cookie would ride
a cross-site `<script src>` (SameSite). This proves it in a real headless browser: for each
JS/JSON endpoint the capture recorded it loads an attacker page on a FOREIGN origin that pulls
the endpoint in with `<script src="https://TARGET/...">`, reusing the captured session, and
detects whether the data was actually read cross-origin:

  jsonp   the endpoint is loaded with the callback param set to a known name the attacker
          page defines; ACCEPTED when that callback fires (the JSON rode into attacker code);
  global  the script executed and defined a new global holding data (object/array/string),
          which the attacker page then reads;
  (none)  the script executed but no read channel fired (executes-cross-site, a lead), or the
          browser refused to execute it (blocked: nosniff + a non-script type, or an error).

The browser is the authority on SameSite: it attaches the target's cookies to the cross-site
`<script src>` only when they are SameSite=None, so a Lax/Strict cookie yields an unauthenticated
response and no read - a true pass, confirmed end to end. Nothing is written and no data value is
printed (only the channel and a global's name). Pulling an authenticated endpoint cross-site is an
active probe, so the send path needs --agree. The WSTG-CLNT-13 judge (step 4) decides.
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import har as harmod

CALLBACK = "__xssiCb"

# Runs in the attacker page: define the JSONP callback, include the endpoint as a script, and
# report whether a read channel fired. A unique marker name keeps new globals attributable.
_DOC = r"""<!doctype html><meta charset=utf-8><body><script>
window.__xssiHit = 0; window.__xssiChan = ""; window.__xssiDone = "";
window.%CB% = function(){ window.__xssiHit = 1; window.__xssiChan = "jsonp"; };
var before = Object.getOwnPropertyNames(window);
var s = document.createElement("script");
s.src = %SRC%;
s.onload = function(){
  if (!window.__xssiHit) {
    try {
      var after = Object.getOwnPropertyNames(window);
      for (var i=0;i<after.length;i++){
        var n = after[i];
        if (before.indexOf(n) >= 0 || n.indexOf("__xssi") === 0 || n === "%CB%") continue;
        var v = window[n];
        if (v && (typeof v === "object" || typeof v === "string")) { window.__xssiHit = 1; window.__xssiChan = "global:" + n; break; }
      }
    } catch(e){}
  }
  window.__xssiDone = "load";
};
s.onerror = function(){ window.__xssiDone = "error"; };
document.body.appendChild(s);
</script>"""


def _with_callback(url: str, jsonp: str | None) -> str:
    """Set the JSONP callback parameter to our known name; leave a non-JSONP URL as is."""
    if not jsonp:
        return url
    sp = urlsplit(url)
    pairs = [(n, CALLBACK if n == jsonp else v) for n, v in parse_qsl(sp.query, keep_blank_values=True)]
    return urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(pairs, quote_via=quote), ""))


def _drive(src_url: str, state: dict | None, proxy: str, timeout_ms: int = 12000) -> dict:
    """Include `src_url` as a script from a foreign (about:blank, opaque) origin and report
    whether it executed and whether a read channel fired. Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"loaded": False, "executed": False, "read": False, "channel": "", "error": f"Playwright not installed ({e})"}
    doc = _DOC.replace("%CB%", CALLBACK).replace("%SRC%", _js_str(src_url))
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            page = ctx.new_page()
            page.on("dialog", lambda d: d.dismiss())
            try:
                page.goto("about:blank", wait_until="load", timeout=timeout_ms)
                page.set_content(doc, timeout=timeout_ms)
                page.wait_for_timeout(2000)
                done = page.evaluate("window.__xssiDone || ''")
                read = bool(page.evaluate("window.__xssiHit || 0"))
                channel = page.evaluate("window.__xssiChan || ''")
            finally:
                ctx.close()
                browser.close()
            return {"loaded": True, "executed": done == "load", "read": read, "channel": channel, "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"loaded": False, "executed": False, "read": False, "channel": "", "error": str(e).splitlines()[0]}


def _js_str(s: str) -> str:
    import json
    return json.dumps(s)


@dataclass
class Finding:
    path: str
    verdict: str            # ACCEPTED | executes-cross-site | blocked | error
    detail: str


def candidates(base: str, har_dir: str | None) -> list[dict]:
    """GET JS/JSON endpoints on the target host from the capture, deduplicated by template."""
    host = (urlsplit(base).hostname or "").lower()
    files = harmod._expand([Path(har_dir)]) if har_dir else []
    out, seen = [], set()
    for ep in harmod.xssi_endpoints(files):
        if ep["method"] != "GET":
            continue
        h = ep["host"].split(":")[0]
        if host and h and h != host:
            continue
        key = (harmod._template(ep["path"]), ep["jsonp"] or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(ep)
    return out


def probe(ep: dict, state, proxy, drive=_drive) -> Finding:
    src = _with_callback(ep["url"], ep["jsonp"])
    r = drive(src, state, proxy)
    if r.get("error"):
        return Finding(ep["path"], "error", r["error"])
    if r.get("read"):
        return Finding(ep["path"], "ACCEPTED", f"data read cross-site ({r.get('channel') or 'read'}; "
                       f"cross-site-auth={ep['code']})")
    if r.get("executed"):
        return Finding(ep["path"], "executes-cross-site", "the script executed cross-site but no read channel "
                       "fired (a global set on a nested object, or a non-JSONP array - read it by hand)")
    return Finding(ep["path"], "blocked", "the browser did not execute it cross-site (nosniff + a non-script "
                   "type, or a load error) - not includable as a script")


def run(args, drive=_drive) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    eps = candidates(base, args.har)
    state, role = domxss_state(base, args.har)
    proxy = args.proxy or os.environ.get("http_proxy", "")

    print(f"# XSSI confirm (WSTG-CLNT-13) on {host}; {len(eps)} JS/JSON endpoint(s)"
          + (f"; session {role}" if role else "; anonymous")
          + "; headless browser; foreign-origin <script src> include")

    if args.list:
        for i, ep in enumerate(eps, 1):
            tag = "  [JSONP]" if ep["jsonp"] else ""
            print(f"{i}\t{ep['path']}\tshape={ep['shape']}\tcross-site-auth={ep['code']}{tag}")
        if not eps:
            print("(no JS/JSON response in the capture; browse the authenticated JS/JSON endpoints and recapture)")
        return 0

    chosen = set(range(1, len(eps) + 1)) if args.all else set(args.request)
    if args.all and not chosen:
        print("\n# nothing to probe: no endpoint found in the crawl/HAR (see --list).", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    if any(not 1 <= n <= len(eps) for n in chosen):
        print(f"--request out of range 1..{len(eps)} (run --list)", file=sys.stderr)
        return 2
    if not args.agree:
        print("this pulls an authenticated endpoint cross-site in a browser (a WAF may flag it); pass --agree",
              file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None
    accepted = errored = 0
    order = sorted(chosen)
    for pos, n in enumerate(order, 1):
        if stop and stop.is_file():
            print(f"\n# stopped: {pos - 1}/{len(order)} done.", flush=True)
            break
        if args.pause and pos > 1:
            time.sleep(args.pause)
        ep = eps[n - 1]
        f = probe(ep, state, proxy, drive)
        print(f"\n[{pos}/{len(order)}] #{n} {f.path}" + ("  [JSONP]" if ep["jsonp"] else ""), flush=True)
        print(f"    => {f.verdict}: {f.detail}", flush=True)
        if f.verdict == "ACCEPTED":
            accepted += 1
        elif f.verdict == "error":
            errored += 1

    if errored and not accepted and errored == len(order):
        print("\n# every load errored (browser/launch problem); verdict unknown.", file=sys.stderr)
        return 4
    print(f"\n# verdict: {accepted} endpoint(s) leaked data to a foreign-origin <script src>. The WSTG-CLNT-13 "
          "judge decides; an endpoint the browser refused to execute cross-site, or whose auth cookie is "
          "SameSite=Lax/Strict, is a pass. executes-cross-site deserves a manual read of what the script defines.")
    return 0


def domxss_state(base: str, har: str | None):
    from . import domxss as domxssmod
    return domxssmod._state_from_har(base, Path(har) if har else None)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="wstg-xssi", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--har", help="har-browse evidence version folder (the endpoints and the authenticated session)")
    ap.add_argument("--list", action="store_true", help="list the JS/JSON endpoints, load nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based endpoint to confirm (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="confirm every endpoint")
    ap.add_argument("--proxy", help="HTTP proxy for the browser (default: $http_proxy)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between loads")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (pulls an authenticated endpoint cross-site)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
