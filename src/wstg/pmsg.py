"""postMessage safety analyser for WSTG-CLNT-11 step 2 (static, local files only).

WSTG-CLNT-11 asks whether cross-document messaging is used safely: a receiver must verify
`event.origin` before acting on a message, and a sender must set a specific `targetOrigin`
rather than `"*"`. Step 1 greps the scripts for the API; this reads the same collected
scripts (and inline HTML handlers) and decides, per occurrence:

  receiver  `addEventListener("message", ...)` / `onmessage =` - UNCHECKED when no
            `event.origin` / `.origin ==` validation appears in the handler window
            (a fail candidate), else checks-origin;
  sender    `postMessage(data, targetOrigin)` - wildcard when the target origin is `"*"`
            (a fail candidate), else a specific target.

It reads local files only and sends nothing, so it runs automatically (`auto_run`). It is a
heuristic over source text: a handler that validates the origin in a separately defined
function, or a target origin built in a variable, is flagged for a human to confirm - the
cross-origin send test and the final call stay with the WSTG-CLNT-11 judge (step 3). Script
source is not customer data, so short code snippets are printed to locate each hit.

    wstg-pmsg DIR [DIR ...]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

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


def _iter_files(roots: list[Path]):
    for root in roots:
        if root.is_file():
            yield root
            continue
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in SUFFIXES:
                yield p


def run(roots: list[str]) -> int:
    paths = [Path(r) for r in roots]
    files = [p for p in _iter_files(paths)]
    unchecked = wildcard = recv = send = 0
    print(f"# postMessage safety analysis (WSTG-CLNT-11) over {len(files)} script/HTML file(s).")
    for fp in files:
        try:
            if fp.stat().st_size > MAX_FILE:
                continue
            text = fp.read_text(errors="replace")
        except OSError:
            continue
        receivers, senders = scan_text(text)
        if not receivers and not senders:
            continue
        name = fp.name
        for verdict, ln, snip in receivers:
            recv += 1
            unchecked += verdict == "UNCHECKED"
            print(f"  receiver {verdict:<13} {name}:{ln}  {snip}")
        for verdict, ln, snip in senders:
            send += 1
            wildcard += verdict == "wildcard"
            print(f"  sender   {verdict:<13} {name}:{ln}  {snip}")
    if recv == 0 and send == 0:
        print("\n# no postMessage receiver or sender in the collected scripts "
              "(check DevTools if messaging is loaded dynamically).")
        return 0
    if unchecked or wildcard:
        print(f"\n# SUSPECTED-web-messaging: {unchecked} receiver(s) with no visible origin check, "
              f"{wildcard} sender(s) with targetOrigin \"*\". Read the flagged handlers and, from another "
              "origin, confirm whether a message is accepted / acted on; record in web-messaging-tests.")
    else:
        print(f"\n# {recv} receiver(s) all check the origin and {send} sender(s) all use a specific target "
              "(static view). Confirm a flagged-as-safe handler is not validating in a helper you cannot see.")
    print("# The WSTG-CLNT-11 judge (step 3) decides; a receiver that checks event.origin and a specific "
          "targetOrigin are a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-pmsg", description=__doc__.split("\n\n")[0])
    ap.add_argument("roots", nargs="+", help="directories (or files) of collected scripts/HTML")
    args = ap.parse_args(argv)
    return run(args.roots)


if __name__ == "__main__":
    raise SystemExit(main())
