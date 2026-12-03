"""Cross-origin postMessage confirmation for WSTG-CLNT-11 step 2 (the send half).

The static analyser (`wstg-pmsg`) flags message receivers with no visible `event.origin`
check. This drives the question in a real headless browser: for each page the crawl found it
loads the page inside an iframe on a FOREIGN (opaque, `null`) origin and posts a unique marker
message to it in a few common shapes (a bare string and an object carrying the marker in
`html`/`cmd`/`message`/... keys). An init script in the framed page hooks the DOM/eval sinks
(`innerHTML`, `document.write`, `eval`) and counts message receivers. If the marker reaches a
sink, a receiver acted on an attacker-origin message without validating it: ACCEPTED.

The marker is harmless (a random token, never script that does anything), nothing is
exfiltrated, and the foreign origin is the page's own opaque `null` - a receiver that checks
`event.origin` against a trusted value correctly rejects it (no sink). It reuses a captured
session (so authenticated handlers run), loads pages read-only, and contacts only the host of
--base. Sending an attacker-origin message into the app is an active probe, so the send path
needs --agree. The WSTG-CLNT-11 judge (step 3) decides; a receiver that validates the origin
is a pass.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import domxss as domxssmod

# Hooks the common DOM/eval sinks and counts message receivers in the framed (target) page.
_INIT = r"""(function(){
  var MARK = "%MARK%";
  window.__pmsgSink = 0; window.__pmsgRecv = 0;
  function hit(){ window.__pmsgSink = 1; }
  try {
    var add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function(t){
      if (String(t).toLowerCase() === "message") window.__pmsgRecv++;
      return add.apply(this, arguments);
    };
  } catch(e){}
  try {
    var _eval = window.eval;
    window.eval = function(s){ if (String(s).indexOf(MARK) >= 0) hit(); return _eval.apply(this, arguments); };
  } catch(e){}
  try {
    var _w = document.write;
    document.write = function(s){ if (String(s).indexOf(MARK) >= 0) hit(); return _w.apply(this, arguments); };
  } catch(e){}
  try {
    var ih = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
    Object.defineProperty(Element.prototype, "innerHTML", {
      configurable: true, get: ih.get,
      set: function(v){ if (String(v).indexOf(MARK) >= 0) hit(); return ih.set.call(this, v); }
    });
  } catch(e){}
})();"""

_KEYS = ("html", "cmd", "message", "content", "url", "data", "value", "text")


def _payloads(mark: str) -> list:
    return [mark, {k: mark for k in _KEYS}]


def _attacker_doc(target_url: str, mark: str) -> str:
    """An attacker page (opaque origin) that frames the target and posts the marker to it."""
    payloads = json.dumps(_payloads(mark))
    return ("<!doctype html><meta charset=utf-8><body><script>"
            "var f=document.createElement('iframe');f.src=" + json.dumps(target_url) + ";"
            "f.onload=function(){var P=" + payloads + ",i=0;"
            "(function s(){if(i<P.length){try{f.contentWindow.postMessage(P[i],'*')}catch(e){}i++;setTimeout(s,150);}})();};"
            "document.body.appendChild(f);</script>")


def _drive(target_url: str, state: dict | None, proxy: str, marker: str, timeout_ms: int = 12000) -> dict:
    """Frame `target_url` on a foreign origin, post the marker, report receivers and whether a
    sink fired. Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"loaded": False, "recv": 0, "sink": False, "error": f"Playwright not installed ({e})"}
    init = _INIT.replace("%MARK%", marker)
    doc = _attacker_doc(target_url, marker)
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            ctx.add_init_script(init)
            page = ctx.new_page()
            page.on("dialog", lambda d: d.dismiss())
            recv = sink = 0
            try:
                page.goto("data:text/html," + quote(doc), wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(1500)
                for fr in page.frames:
                    if fr == page.main_frame:
                        continue
                    try:
                        recv += int(fr.evaluate("window.__pmsgRecv||0") or 0)
                        if fr.evaluate("typeof window.onmessage==='function'"):
                            recv += 1
                        if fr.evaluate("window.__pmsgSink||0"):
                            sink = 1
                    except Exception:   # noqa: BLE001 - a detached/navigated frame is just skipped
                        pass
            finally:
                ctx.close()
                browser.close()
            return {"loaded": True, "recv": recv, "sink": bool(sink), "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"loaded": False, "recv": 0, "sink": False, "error": str(e).splitlines()[0]}


@dataclass
class Finding:
    url: str
    verdict: str                 # ACCEPTED | receiver-no-sink | no-receiver | error
    detail: str


def probe(url, mark, state, proxy, drive=_drive) -> Finding:
    r = drive(url, state, proxy, mark)
    if r.get("error"):
        return Finding(url, "error", r["error"])
    if r.get("sink"):
        return Finding(url, "ACCEPTED", f"a foreign-origin message reached a DOM/eval sink ({r.get('recv', 0)} receiver(s))")
    if r.get("recv"):
        return Finding(url, "receiver-no-sink", f"{r['recv']} receiver(s), but the marker did not reach a watched sink")
    return Finding(url, "no-receiver", "no message receiver on this page")


def run(args, drive=_drive) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    cap = args.max or domxssmod.MAX_PAGES
    pages = domxssmod._pages_from_katana(base, Path(args.katana) if args.katana else None, cap)
    state, role = domxssmod._state_from_har(base, Path(args.har) if args.har else None)
    proxy = args.proxy or os.environ.get("http_proxy", "")

    print(f"# postMessage confirm (WSTG-CLNT-11) on {host}; {len(pages)} page(s)"
          + (f"; session {role}" if role else "; anonymous")
          + "; headless browser; foreign (opaque null) origin")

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
    if not args.agree:
        print("this sends a foreign-origin message into the app in a browser (a WAF may flag it); pass --agree",
              file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None
    mark = "pmsg" + secrets.token_hex(4)
    accepted = errored = 0
    order = sorted(chosen)
    for pos, n in enumerate(order, 1):
        if stop and stop.is_file():
            print(f"\n# stopped: {pos - 1}/{len(order)} done.", flush=True)
            break
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe(pages[n - 1], mark, state, proxy, drive)
        print(f"\n[{pos}/{len(order)}] #{n} {pages[n - 1]}", flush=True)
        print(f"    => {f.verdict}: {f.detail}", flush=True)
        if f.verdict == "ACCEPTED":
            accepted += 1
        elif f.verdict == "error":
            errored += 1

    if errored and not accepted and errored == len(order):
        print("\n# every load errored (browser/launch problem); verdict unknown.", file=sys.stderr)
        return 4
    print(f"\n# verdict: {accepted} receiver(s) accepted a foreign-origin message into a sink. The WSTG-CLNT-11 "
          "judge decides; a receiver that validates event.origin is a pass. receiver-no-sink still deserves a read "
          "(the handler may act in a way this probe does not watch).")
    return 0
