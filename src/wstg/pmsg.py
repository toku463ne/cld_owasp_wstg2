"""postMessage safety analyser for WSTG-CLNT-11 step 2.

WSTG-CLNT-11 asks whether cross-document messaging is used safely: a receiver must verify
`event.origin` before acting on a message, and a sender must set a specific `targetOrigin`
rather than `"*"`. Step 1 greps the scripts for the API; the default command here reads the
browser capture (its HAR JS/HTML response bodies and the `dom-*.jsonl` snapshots of the
rendered pages, where messaging loaded by script shows) and any collected scripts/HTML, and
decides, per occurrence:

  receiver  `addEventListener("message", ...)` / `onmessage =` - UNCHECKED when no
            `event.origin` / `.origin ==` validation appears in the handler window
            (a fail candidate), else checks-origin;
  sender    `postMessage(data, targetOrigin)` - wildcard when the target origin is `"*"`
            (a fail candidate), else a specific target.

The default command reads local files only and sends nothing, so it runs automatically
(`auto_run`) and collects the web-messaging-tests evidence from the har-browse capture. It is
a heuristic over source text: a handler that validates the origin in a separately defined
function, or a target origin built in a variable, is flagged for a human to confirm. Script
source is not customer data, so short code snippets are printed to locate each hit. When the
roots hold nothing it can read (no HAR, snapshot, or script) it exits 4 - a missing capture is
never "no messaging".

The `confirm` subcommand drives the question in a real headless browser (WSTG-CLNT-11 step 2,
the cross-origin send half): for each page the crawl found it records the live message
receivers and then sends a marker message from a FOREIGN origin, reporting ACCEPTED when the
marker reaches a DOM/eval sink. That sends real attacker input into the page, so it needs
--agree. The WSTG-CLNT-11 judge (step 3) decides; a receiver that checks event.origin and a
specific targetOrigin are a pass.

    wstg-pmsg ROOT [ROOT ...]             # static: a har-browse folder, or scripts/HTML files
    wstg-pmsg confirm --base URL [--katana DIR] [--har DIR] (--list | --all | --request N ...)
                      [--agree] [--proxy URL] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import har as harmod

SUFFIXES = {".js", ".mjs", ".html", ".htm"}
MAX_FILE = 4 * 1024 * 1024
WINDOW = 600                       # chars of handler body to scan for an origin check
_RECEIVER = re.compile(r"""addEventListener\(\s*['"]message['"]|\bonmessage\s*=""", re.I)
_SENDER = re.compile(r"""\.?postMessage\s*\(""", re.I)
_ORIGIN_CHECK = re.compile(r"""\.origin\b|\borigin\s*[=!]==?|\borigin\s*\.\s*(?:match|indexOf|includes|startsWith)""", re.I)
_WILDCARD_ARG = re.compile(r""",\s*['"]\*['"]""")


def _snippet(text: str, pos: int, span: int = 70) -> str:
    seg = text[pos:pos + span].replace("\n", " ").replace("\r", " ")
    return re.sub(r"\s+", " ", seg).strip()


def _lineno(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _short(u: str) -> str:
    from urllib.parse import urlsplit
    sp = urlsplit(u)
    return (sp.path or u) + (("?" + sp.query.split("&", 1)[0] + "…") if sp.query else "")


def _args_window(text: str, open_paren: int) -> str:
    """The argument list of a call starting at the '(' index, balanced, capped."""
    depth, i, n = 0, open_paren, len(text)
    while i < n and i < open_paren + 400:
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren:i + 1]
        i += 1
    return text[open_paren:open_paren + 400]


def scan_text(text: str):
    """(receivers, senders): each a list of (verdict, lineno, snippet)."""
    receivers, senders = [], []
    starts = [m.start() for m in _RECEIVER.finditer(text)]
    for i, start in enumerate(starts):
        # bound the handler window so an origin check in the NEXT receiver cannot leak in
        nxt = starts[i + 1] if i + 1 < len(starts) else len(text)
        window = text[start:min(start + WINDOW, nxt)]
        verdict = "checks-origin" if _ORIGIN_CHECK.search(window) else "UNCHECKED"
        receivers.append((verdict, _lineno(text, start), _snippet(text, start)))
    for m in _SENDER.finditer(text):
        paren = text.index("(", m.start())
        args = _args_window(text, paren)
        verdict = "wildcard" if _WILDCARD_ARG.search(args) else "specific-target"
        senders.append((verdict, _lineno(text, m.start()), _snippet(text, m.start())))
    return receivers, senders


def scan_har(path: Path):
    """(label, text) of each JS/HTML response body in one .har file. Flash/messaging loaded
    after login only shows in the capture, so this reads the recorded bodies."""
    entries = harmod._load(path)
    if entries is None:
        return
    for e in entries:
        resp = e.get("response") or {}
        ct = (((resp.get("content") or {}).get("mimeType")) or "").lower()
        url = ((e.get("request") or {}).get("url")) or ""
        bare = url.lower().split("?", 1)[0]
        is_code = ("javascript" in ct or "ecmascript" in ct or "text/html" in ct
                   or bare.endswith((".js", ".mjs")))
        if not is_code:
            continue
        body = harmod._body_text(resp)
        if body:
            yield f"HAR {path.name} {_short(url)}", body


def scan_dom(path: Path):
    """(label, html) of each page in a DOM snapshot file (`dom-*.jsonl` of `wstg capture`)."""
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        try:
            page = json.loads(line)
        except ValueError:
            continue
        if isinstance(page, dict) and isinstance(page.get("html"), str):
            yield f"DOM {_short(str(page.get('url') or '')) or path.name}", page["html"]


def _iter_files(roots: list[Path]):
    for root in roots:
        if root.is_file():
            yield root
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and (p.suffix.lower() in SUFFIXES or p.suffix.lower() in (".har", ".jsonl")):
                yield p


def _scan_blob(label: str, text: str, counters: dict) -> None:
    """Scan one source blob and print any receiver/sender hit it holds."""
    receivers, senders = scan_text(text)
    for verdict, ln, snip in receivers:
        counters["recv"] += 1
        counters["unchecked"] += verdict == "UNCHECKED"
        print(f"  receiver {verdict:<13} {label}:{ln}  {snip}")
    for verdict, ln, snip in senders:
        counters["send"] += 1
        counters["wildcard"] += verdict == "wildcard"
        print(f"  sender   {verdict:<13} {label}:{ln}  {snip}")


def run(roots: list[str]) -> int:
    files = list(_iter_files([Path(r) for r in roots]))
    c = {"unchecked": 0, "wildcard": 0, "recv": 0, "send": 0}
    scanned = hars = 0
    print(f"# postMessage safety analysis (WSTG-CLNT-11) over {len(files)} file(s).")
    for fp in files:
        try:
            if fp.stat().st_size > MAX_FILE:
                continue
        except OSError:
            continue
        suffix = fp.suffix.lower()
        if suffix == ".har":
            hars += 1
            scanned += 1
            for label, body in scan_har(fp):
                _scan_blob(label, body, c)
            continue
        if suffix == ".jsonl":
            scanned += 1
            for label, html in scan_dom(fp):
                _scan_blob(label, html, c)
            continue
        try:
            text = fp.read_text(errors="replace")
        except OSError:
            continue
        scanned += 1
        _scan_blob(fp.name, text, c)

    if not scanned:
        print("no HAR file, DOM snapshot, or script found: save a browser capture (har-browse) of the "
              "main flows first; without it the absence of messaging is not shown.", file=sys.stderr)
        return 4
    if c["recv"] == 0 and c["send"] == 0:
        print("\n# no postMessage receiver or sender in the capture or collected scripts "
              "(the expected result when the app uses no cross-document messaging).")
        return 0
    if c["unchecked"] or c["wildcard"]:
        print(f"\n# SUSPECTED-web-messaging: {c['unchecked']} receiver(s) with no visible origin check, "
              f"{c['wildcard']} sender(s) with targetOrigin \"*\". Read the flagged handlers and confirm from a "
              "foreign origin (Tools > postMessage confirm); record in web-messaging-tests.")
    else:
        print(f"\n# {c['recv']} receiver(s) all check the origin and {c['send']} sender(s) all use a specific target "
              "(static view). Confirm a flagged-as-safe handler is not validating in a helper you cannot see.")
    print("# The WSTG-CLNT-11 judge (step 3) decides; a receiver that checks event.origin and a specific "
          "targetOrigin are a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "confirm":
        cf = argparse.ArgumentParser(prog="wstg-pmsg confirm",
                                     description="cross-origin postMessage confirmation (WSTG-CLNT-11 step 2)")
        cf.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
        cf.add_argument("--katana", help="katana-crawl evidence version folder (the pages to load)")
        cf.add_argument("--har", help="har-browse evidence version folder (for the authenticated session)")
        cf.add_argument("--list", action="store_true", help="list the pages, load nothing")
        cf.add_argument("--request", type=int, action="append", default=[], metavar="N",
                        help="1-based page to probe (repeatable; see --list)")
        cf.add_argument("--all", action="store_true", help="probe every page")
        cf.add_argument("--max", type=int, help="pages at most")
        cf.add_argument("--proxy", help="HTTP proxy for the browser (default: $http_proxy)")
        cf.add_argument("--pause", type=float, default=0, help="seconds between loads")
        cf.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
        cf.add_argument("--agree", action="store_true", help="confirm the owner agreed (sends a foreign-origin message)")
        from . import pmsg_confirm
        return pmsg_confirm.run(cf.parse_args(argv[1:]))

    ap = argparse.ArgumentParser(prog="wstg-pmsg", description=__doc__.split("\n\n")[0])
    ap.add_argument("roots", nargs="+", help="a har-browse folder, or files/directories of scripts/HTML")
    return run(ap.parse_args(argv).roots)


if __name__ == "__main__":
    raise SystemExit(main())
