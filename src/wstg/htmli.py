"""HTML-injection probe for WSTG-CLNT-03 step 2 (and step 3 with --confirm).

WSTG-CLNT-03 asks whether input is interpreted as HTML in the page (fake headings, links, a
fake login form) even when no script runs - content spoofing and phishing. The output-
encoding check (WSTG-INPV-01, `wstg-reflect`) already answers this for GET parameters at the
character level (a raw `<` returned = interpreted). This goes further and is the dedicated
CLNT-03 tool:

  - it sends REAL markup - `<h1>MARK</h1>`, an attribute break-out `"><h1>MARK</h1>`, and a
    content-spoofing fake link - not single characters;
  - it covers POST form fields parsed from the crawled pages, not only GET parameters;
  - per input it decides interpreted (the marker comes back wrapped in a real tag),
    escaped (the marker comes back HTML-encoded, `&lt;h1&gt;MARK`), filtered (reflected but
    the tags were stripped), or not-reflected.

With --confirm it then loads each interpreted GET case in a real headless browser (Chromium
via Playwright, reusing the captured session) and checks the DOM for the injected element -
WSTG-CLNT-03 step 3, the render proof. Form POST cases still render-confirm by hand.

The markup is harmless (a heading, a link, a dummy form to a documentation host); nothing
runs. Submitting a form can change state, so the send path needs --agree; only the host of
--base is contacted. The per-WSTG judge decides; an escaped input is a pass.

    wstg-htmli --base URL [--katana DIR] [--har DIR] (--list | --all)
               [--confirm] [--proxy URL] [--agree] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit

from . import entrypoints as ep
from . import har as harmod
from . import reflect as reflmod
from . import busl as buslmod
from . import domxss as domxssmod

MAX_INPUTS = 40
MAX_FORMS = 20
_TEXT_TYPES = {"", "text", "search", "url", "email", "tel", "textarea"}
_ENC = re.compile(r"(&lt;|&#0*60;|&#x0*3c;|&quot;|&#0*34;|&#x0*22;)", re.I)


def payloads(mark: str) -> list[tuple[str, str, str]]:
    """(context label, markup sent, the raw substring that proves it was interpreted)."""
    h1 = f"<h1>{mark}</h1>"
    return [
        ("body", h1, h1),
        ("attribute break-out", f'">{h1}', h1),
        ("content-spoof link", f'<a href="//example.test/{mark}">{mark}</a>', f'<a href="//example.test/{mark}">'),
    ]


def classify(body: str, raw_needle: str, mark: str) -> str:
    """interpreted | escaped | filtered | not-reflected for one response."""
    if not body:
        return "not-reflected"
    if raw_needle in body:
        return "interpreted"
    if mark not in body:
        return "not-reflected"
    for m in re.finditer(re.escape(mark), body):
        if _ENC.search(body[max(0, m.start() - 40):m.start() + len(mark) + 40]):
            return "escaped"
    return "filtered"


def _worst(results: list[str]) -> str:
    for v in ("interpreted", "filtered", "escaped", "not-reflected"):
        if v in results:
            return v
    return "not-reflected"


# ---- input gathering ---------------------------------------------------------------

def _get_url(path_pairs_name: tuple[str, list, str], scheme: str, netloc: str, payload: str) -> str:
    path, pairs, name = path_pairs_name
    q = urlencode([(n, payload if n == name else v) for n, v in pairs], quote_via=quote)
    return urlunsplit((scheme, netloc, path, q, ""))


def form_candidates(base: str, katana: Path | None, har: Path | None) -> list:
    sp = urlsplit(base.rstrip("/"))
    host = (sp.hostname or "").lower()
    origin = f"{sp.scheme}://{sp.netloc}"
    out, seen = [], set()
    for folder in [p for p in (katana, har) if p]:
        for fp in buslmod._iter_response_files(folder):
            page = origin + "/" + fp.stem
            try:
                text = fp.read_text(errors="replace")
            except OSError:
                continue
            for form in buslmod._parse(text, page):
                action_url = urljoin(page + "/", form.action) if form.action else page
                if (urlsplit(action_url).hostname or host).lower() != host:
                    continue
                if not any(f.name and f.type.lower() in _TEXT_TYPES for f in form.fields):
                    continue
                key = (form.method, urlsplit(action_url).path, tuple(sorted(form.names)))
                if key in seen:
                    continue
                seen.add(key)
                form.action = action_url
                out.append(form)
                if len(out) >= MAX_FORMS:
                    return out
    return out


def _submit_field(form, name: str, payload: str, cookie: str) -> ep.Answer:
    pairs = [(f.name, payload if f.name == name else buslmod._valid(f)) for f in form.fields if f.name]
    if form.method == "POST":
        data = urlencode(pairs, quote_via=quote).encode()
        return ep.fetch(form.action, cookie=cookie, data=data, method="POST",
                        extra_headers={"Content-Type": "application/x-www-form-urlencoded"})
    url = form.action + ("&" if "?" in form.action else "?") + urlencode(pairs, quote_via=quote)
    return ep.fetch(url, cookie=cookie)


# ---- browser render confirm (step 3) -----------------------------------------------

def _drive_render(url: str, state, proxy: str, markid: str, timeout_ms: int = 12000) -> dict:
    """Load `url` headless and report whether an element with id=markid exists (the injected
    markup became a real DOM node). Injected in tests."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {"rendered": False, "error": f"Playwright not installed ({e})"}
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, proxy={"server": proxy} if proxy else None)
            ctx = browser.new_context(storage_state=state, ignore_https_errors=True)
            page = ctx.new_page()
            try:
                page.goto(url, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(600)
                rendered = bool(page.evaluate(f"!!document.getElementById({markid!r})"))
            finally:
                ctx.close()
                browser.close()
            return {"rendered": rendered, "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any launch/render failure as text
        return {"rendered": False, "error": str(e).splitlines()[0]}


# ---- run ---------------------------------------------------------------------------

def run(args, drive=_drive_render) -> int:
    base = args.base.rstrip("/")
    katana = Path(args.katana) if args.katana else None
    har = Path(args.har) if args.har else None
    sp = urlsplit(base)
    host, netloc, scheme = (sp.hostname or "").lower(), sp.netloc, sp.scheme
    get_cands, states = reflmod.candidates(base, katana, har)
    cookie, _ = reflmod._cookie_for(states, scheme, host) if states else ("", "")
    forms = form_candidates(base, katana, har)

    # flatten GET params to one entry per (path, param)
    get_inputs = []
    for path, pairs in get_cands:
        for name, _v in pairs:
            get_inputs.append((path, pairs, name))
    get_inputs = get_inputs[:MAX_INPUTS]

    if args.list:
        print(f"# {len(get_inputs)} GET parameter input(s) and {len(forms)} form(s) from the crawl "
              "(nothing sent). Probe with --all --agree.")
        for path, _pairs, name in get_inputs:
            print(f"GET  {path}?{name}")
        for f in forms:
            inj = ",".join(x.name for x in f.fields if x.name and x.type.lower() in _TEXT_TYPES)
            print(f"{f.method:<4} {urlsplit(f.action).path}  fields={inj}")
        if not get_inputs and not forms:
            print("\n(no reflected parameter or form in the crawl; collect katana-crawl / har-browse first)")
        return 0

    if not args.all:
        print("give --all to probe every input (see --list)", file=sys.stderr)
        return 2
    if not args.agree:
        print("injecting markup into a form submits it and may change state; pass --agree to confirm "
              "the owner agreed", file=sys.stderr)
        return 2
    if not get_inputs and not forms:
        print("no reflected parameter or form found; collect katana-crawl / har-browse first", file=sys.stderr)
        return 4

    mark = "clnt3mark" + secrets.token_hex(3)
    stop = Path(args.stop_file) if args.stop_file else None
    pl = payloads(mark)
    print(f"# HTML-injection probe on {host}: {len(get_inputs)} GET param(s) + {len(forms)} form(s), "
          f"marker '{mark}'. Markup is harmless; interpreted = it comes back in a real tag.")
    interpreted_get: list[tuple[str, tuple]] = []
    answered = 0

    def _probe(label: str, send) -> None:
        nonlocal answered
        results = []
        for plabel, payload, needle in pl:
            if stop and stop.is_file():
                break
            if args.pause and results:
                time.sleep(args.pause)
            a = send(payload)
            if a.status is not None:
                answered += 1
            results.append((plabel, classify(a.body or "", needle, mark)))
        verdict = _worst([r for _, r in results])
        detail = ", ".join(f"{pl_}={r}" for pl_, r in results)
        print(f"  {label}: {verdict}  ({detail})", flush=True)
        return verdict

    print("\n# GET parameters:")
    for path, pairs, name in get_inputs:
        if stop and stop.is_file():
            print("# stopped.", flush=True)
            break
        v = _probe(f"{path}?{name}",
                   lambda payload, _p=(path, pairs, name): ep.fetch(_get_url(_p, scheme, netloc, payload), cookie=cookie))
        if v == "interpreted":
            interpreted_get.append((f"{path}?{name}", (path, pairs, name)))

    if forms:
        print("\n# form fields (submitting forms - mutating):")
        for form in forms:
            if stop and stop.is_file():
                break
            for field in [f for f in form.fields if f.name and f.type.lower() in _TEXT_TYPES]:
                if stop and stop.is_file():
                    break
                _probe(f"{form.method} {urlsplit(form.action).path} [{field.name}]",
                       lambda payload, _f=form, _n=field.name: _submit_field(_f, _n, payload, cookie))

    if answered == 0:
        print("\nno request got an answer; check the scope and the capture.", file=sys.stderr)
        return 4

    if interpreted_get:
        print(f"\n# SUSPECTED-html-injection: {len(interpreted_get)} GET input(s) reflected markup un-encoded "
              "(plus any interpreted form field above). Content spoofing / phishing even without script.")
    else:
        print("\n# no input reflected markup un-encoded in the raw response (escaped/filtered/not-reflected).")

    if args.confirm and interpreted_get:
        markid = mark + "id"
        state, _ = domxssmod._state_from_har(base, har)
        confirm_payload = f'<h1 id="{markid}">{markid}</h1>'
        print(f"\n# render confirm (step 3): loading each interpreted GET case in a headless browser, "
              f"looking for <h1 id={markid}>.", flush=True)
        for label, pin in interpreted_get:
            if stop and stop.is_file():
                break
            r = drive(_get_url(pin, scheme, netloc, confirm_payload), state, args.proxy or "", markid)
            if r.get("error"):
                print(f"  {label}: browser error - {r['error']}", flush=True)
            elif r.get("rendered"):
                print(f"  {label}: RENDERED - the injected <h1> is a real element in the DOM.", flush=True)
            else:
                print(f"  {label}: not rendered (shown as text / not present).", flush=True)

    print("\n# Record each input, context, and interpreted/escaped in html-injection-tests. The judge "
          "(step 4) decides; an escaped input is a pass. If markup runs script it is WSTG-INPV-01 XSS.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-htmli", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence folder (parameters and forms)")
    ap.add_argument("--har", help="har-browse evidence folder (more parameters, the session)")
    ap.add_argument("--list", action="store_true", help="list candidate inputs, send nothing")
    ap.add_argument("--all", action="store_true", help="probe every input")
    ap.add_argument("--confirm", action="store_true",
                    help="render-confirm interpreted GET cases in a headless browser (step 3)")
    ap.add_argument("--proxy", help="proxy for the browser confirm (server URL)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--max", type=int, default=0, help="(reserved)")
    ap.add_argument("--agree", action="store_true",
                    help="confirm the owner agreed (injecting into a form submits it)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
