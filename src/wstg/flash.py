"""Flash (SWF) cross-site-flashing finder for WSTG-CLNT-08 step 2 (static, local files only).

WSTG-CLNT-08 asks whether any remaining Flash content is unsafe: an `<object>`/`<embed>` that
runs an SWF with allowScriptAccess=always, allowDomain=* or allowNetworking=all, or FlashVars
that let script run / navigation be controlled. The step-1 grep only catches URLs that end in
`.swf`; this reads the browser capture - its HAR files and DOM snapshots - (and any collected
markup/scripts) to find Flash more reliably and pull out the dangerous embed settings:

  - SWF ASSETS: `*.swf` references in the markup/scripts, `<param name="movie">`,
    `swfobject.embedSWF(...)`, plus - from the HAR - any request to a `.swf` and any response
    whose Content-Type is application/x-shockwave-flash (how the user asked to find it);
  - EMBED SETTINGS: allowScriptAccess / allowNetworking / allowDomain from `<param>` tags,
    `<embed>` attributes and swfobject calls, flagging the unsafe values (always / all / *);
  - FLASHVARS: whether FlashVars are passed (keys only are shown, never the values).

It reads local files only and sends nothing. It collects the flash-tests evidence
automatically from the browser capture (`wstg-flash {ev:har-browse}`: the HAR files and the
`dom-*.jsonl` snapshots of the rendered pages, where Flash embedded by script shows). When the
given roots hold nothing it can read (no HAR, snapshot, or markup) it exits 4: a missing capture
is never "no Flash". It cannot
decompile the SWF itself, so what the SWF does with its FlashVars stays a manual review (a
decompiler such as ffdec); the embed-side settings, which are the main cross-site-flashing
control, are reported here. On a modern site the expected result is "no Flash content"; any
remaining SWF should be removed. The WSTG-CLNT-08 judge (step 3) decides.

    wstg-flash {ev:har-browse}        # the flash-tests evidence: a capture's HARs + DOM snapshots
    wstg-flash ROOT [ROOT ...]        # directories/files of *.har, dom-*.jsonl, markup/scripts
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import har as harmod

MARKUP_SUFFIXES = {".html", ".htm", ".js", ".mjs", ".xml", ".svg", ".jsp", ".php", ".aspx"}
MAX_FILE = 4 * 1024 * 1024
_SWF_REF = re.compile(r"""[A-Za-z0-9_.:/%?=&~-]+\.swf\b""", re.I)
_PARAM = re.compile(
    r"""<param\b[^>]*\bname\s*=\s*["']?(allowscriptaccess|allownetworking|allowdomain|flashvars|movie)["']?"""
    r"""[^>]*?\bvalue\s*=\s*["']?([^"'>]*)""", re.I)
_ATTR = re.compile(
    r"""\b(allowscriptaccess|allownetworking|allowdomain|flashvars|movie)\b\s*[:=]\s*["']([^"']*)["']""", re.I)
_EMBED_SWF = re.compile(r"""embedSWF\s*\(\s*["']([^"']+)["']""", re.I)
_FLASH_MIME = re.compile(r"shockwave-flash|x-flash|application/x-shockwave", re.I)

UNSAFE = {
    ("allowscriptaccess", "always"),
    ("allownetworking", "all"),
    ("allowdomain", "*"),
}


def _flashvars_keys(value: str) -> list[str]:
    try:
        return [k for k, _ in parse_qsl(value, keep_blank_values=True)][:12]
    except ValueError:
        return []


def scan_markup(text: str):
    """(swf_refs, settings, flashvars_keys) from one markup/script file."""
    swf = set(m.group(0).rstrip('",;)') for m in _SWF_REF.finditer(text))
    swf.update(m.group(1) for m in _EMBED_SWF.finditer(text))
    settings, fv_keys = [], []
    for rx in (_PARAM, _ATTR):
        for m in rx.finditer(text):
            name, value = m.group(1).lower(), m.group(2).strip()
            if name == "movie":
                if value.lower().endswith(".swf") or ".swf?" in value.lower():
                    swf.add(value)
            elif name == "flashvars":
                fv_keys.extend(_flashvars_keys(value))
            else:
                settings.append((name, value))
    return swf, settings, fv_keys


def scan_har(path: Path):
    """(swf_urls, flash_responses) from one .har file."""
    entries = harmod._load(path)
    if entries is None:
        return set(), set()
    swf, served = set(), set()
    for e in entries:
        url = ((e.get("request") or {}).get("url")) or ""
        if url.lower().split("?", 1)[0].endswith(".swf"):
            swf.add(url)
        mime = (((e.get("response") or {}).get("content") or {}).get("mimeType")) or ""
        if _FLASH_MIME.search(mime):
            served.add(url or "(unknown url)")
    return swf, served


def scan_dom(path: Path):
    """(url, html) of each page in a DOM snapshot file (`dom-*.jsonl` of `wstg capture`)."""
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
            yield str(page.get("url") or ""), page["html"]


def _iter_files(roots: list[Path]):
    for root in roots:
        if root.is_file():
            yield root
        elif root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    yield p


def _short(u: str) -> str:
    sp = urlsplit(u)
    return (sp.path or u) + (("?" + sp.query.split("&", 1)[0] + "…") if sp.query else "")


def run(roots: list[str]) -> int:
    swf_assets: dict[str, str] = {}      # url/ref -> where found
    settings: list[tuple[str, str, str]] = []   # (name, value, file)
    flash_responses: set[str] = set()
    fv_keys: set[str] = set()
    files = list(_iter_files([Path(r) for r in roots]))
    hars = scanned = 0
    for fp in files:
        try:
            if fp.stat().st_size > MAX_FILE:
                continue
        except OSError:
            continue
        if fp.suffix.lower() == ".har":
            hars += 1
            scanned += 1
            swf, served = scan_har(fp)
            for u in swf:
                swf_assets.setdefault(u, f"HAR {fp.name}")
            for u in served:
                flash_responses.add(u)
                swf_assets.setdefault(u, f"HAR {fp.name} (x-shockwave-flash)")
            continue
        if fp.suffix.lower() == ".jsonl":
            # The rendered pages of a capture: Flash embedded by script shows here only.
            scanned += 1
            for url, html in scan_dom(fp):
                where = f"DOM {_short(url) or fp.name}"
                swf, sets, keys = scan_markup(html)
                for u in swf:
                    swf_assets.setdefault(u, where)
                for name, value in sets:
                    settings.append((name, value, where))
                fv_keys.update(keys)
            continue
        if fp.suffix.lower() not in MARKUP_SUFFIXES:
            continue
        try:
            text = fp.read_text(errors="replace")
        except OSError:
            continue
        scanned += 1
        swf, sets, keys = scan_markup(text)
        for u in swf:
            swf_assets.setdefault(u, fp.name)
        for name, value in sets:
            settings.append((name, value, fp.name))
        fv_keys.update(keys)

    print(f"# Flash (SWF) cross-site-flashing finder (WSTG-CLNT-08) over {scanned} file(s), "
          f"{hars} HAR(s).")
    if not scanned:
        print("no HAR file, DOM snapshot, or markup found: save a browser capture (har-browse) of the "
              "main flows first; without it the absence of Flash is not shown.", file=sys.stderr)
        return 4
    if not swf_assets and not settings:
        print("\n# no Flash content found (no SWF asset, embed, or x-shockwave-flash response). "
              "The expected result today; record 'no Flash content'.")
        return 0

    for url, where in sorted(swf_assets.items()):
        print(f"  SWF asset  {_short(url)}   [{where}]")
    if flash_responses:
        print(f"  ({len(flash_responses)} response(s) served with Content-Type application/x-shockwave-flash)")

    unsafe = []
    for name, value, fname in settings:
        bad = (name, value.lower()) in UNSAFE
        print(f"  setting    {name}={value or '(empty)'}{'  <== UNSAFE' if bad else ''}   [{fname}]")
        if bad:
            unsafe.append((name, value))
    if fv_keys:
        print(f"  flashvars  passed; keys: {', '.join(sorted(fv_keys))} (values hidden)")

    if unsafe:
        print(f"\n# SUSPECTED-cross-site-flashing: {len(unsafe)} unsafe embed setting(s) "
              f"({', '.join(f'{n}={v}' for n, v in unsafe)}) on remaining Flash content. Remove the SWF; "
              "if it must stay, allowScriptAccess should be sameDomain/never, allowDomain specific, no allowNetworking=all.")
    else:
        print("\n# SWF content is present but no unsafe embed setting (allowScriptAccess=always / allowDomain=* / "
              "allowNetworking=all) was found statically. Remove dead Flash anyway.")
    print("# STILL MANUAL: decompile the SWF (e.g. ffdec) to see what it does with its FlashVars. "
          "The WSTG-CLNT-08 judge (step 3) decides; add the review to flash-tests (edit it: a new version).")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-flash", description=__doc__.split("\n\n")[0])
    ap.add_argument("roots", nargs="+", help="the har-browse evidence folder, or files/directories of *.har, dom-*.jsonl, markup/scripts")
    return run(ap.parse_args(argv).roots)


if __name__ == "__main__":
    raise SystemExit(main())
