"""Soft-404-aware view of the auth-pages evidence, for the ATHN / IDNT steps.

`auth-pages` probes common login, registration and password-reset paths with one GET each.
On a site that answers 200 for unknown paths, every probe looks like a hit and every page
body is the same catch-all "not found" page, so a step that greps the status lines or the
page bodies reports the error page as if it were a login form.

The collection also fetches one path that cannot exist, saved as `pages/_soft404-baseline.html`
and listed in `stdout.txt`. This tool reads that baseline and leaves out the paths and bodies
that are just the catch-all page, so a step's grep runs on the real pages only. When the
baseline is a genuine 404 (the site returns a proper not-found), nothing is a soft-404 and the
only pages dropped are the 404/000 ones, exactly as before. When there is no baseline (evidence
collected before it was added), every non-404 line and every page body is kept, so old evidence
still works.

Reads files only and sends nothing: it is an auto-run local tool (see analysis.LOCAL_TOOLS).

    wstg-authpages lines EVDIR            # stdout.txt lines of real pages (drops 404/000 and the soft-404 page)
    wstg-authpages files EVDIR [NAME ...] # absolute paths of page bodies that differ from the soft-404 page
"""
from __future__ import annotations

import argparse
import sys
from difflib import SequenceMatcher
from pathlib import Path

BASELINE_FILE = "_soft404-baseline.html"
_READ_CAP = 200_000          # characters compared when telling a body from the baseline
_SAME_RATIO = 0.95           # a body at least this similar to the baseline is the catch-all page
_DEAD = {"404", "000"}


def _split(line: str) -> tuple[str, str, str] | None:
    """(code, size, url) of a stdout.txt line, or None. The curl -w format is
    "code size content_type url -> redirect"; content_type may hold a space
    (text/html; charset=utf-8), so the url is taken as the last token before " -> "."""
    left, sep, _ = line.partition(" -> ")
    if not sep:
        return None
    toks = left.split()
    if len(toks) < 3 or not toks[0].isdigit():
        return None
    return toks[0], toks[1], toks[-1]


def _baseline_line(rows: list[tuple[str, str, str]]) -> tuple[str, str, str] | None:
    for code, size, url in rows:
        if "soft404" in url.lower():
            return code, size, url
    return None


def real_lines(evdir: Path) -> list[str]:
    """The stdout.txt lines worth looking at: not 404/000, not the soft-404 baseline line,
    and - when the baseline itself answered (a soft-404 site) - not a line that looks like the
    catch-all page (same status, size within a small margin of the baseline)."""
    try:
        raw = (evdir / "stdout.txt").read_text(errors="replace").splitlines()
    except OSError:
        return []
    rows = [(_split(ln), ln) for ln in raw]
    parsed = [(p, ln) for p, ln in rows if p]
    base = _baseline_line([p for p, _ in parsed])
    base_code, base_size = (base[0], base[1]) if base else ("", "")
    soft = base is not None and base_code not in _DEAD and base_size.isdigit()
    tol = max(64, int(int(base_size) * 0.02)) if soft else 0

    out = []
    for (code, size, url), ln in parsed:
        if "soft404" in url.lower():                 # the baseline probe itself
            continue
        if code in _DEAD:
            continue
        if soft and code == base_code and size.isdigit() \
                and abs(int(size) - int(base_size)) <= tol:
            continue                                  # looks like the catch-all page
        out.append(ln)
    return out


def _ratio(a: str, b: str) -> float:
    return SequenceMatcher(None, a[:_READ_CAP], b[:_READ_CAP], autojunk=False).ratio()


def real_files(evdir: Path, names: list[str]) -> list[Path]:
    """Absolute paths of page bodies that are not the soft-404 catch-all page. With `names`,
    only those file names are considered (basename match); otherwise every file under pages/.
    The baseline file is always left out."""
    pages = evdir / "pages"
    if not pages.is_dir():
        return []
    wanted = {n.rsplit("/", 1)[-1] for n in names}
    cands = sorted(p for p in pages.iterdir()
                   if p.is_file() and not p.is_symlink() and p.name != BASELINE_FILE
                   and (not wanted or p.name in wanted))
    baseline = pages / BASELINE_FILE
    base_text = ""
    if baseline.is_file():
        base_text = baseline.read_text(errors="replace")
    out = []
    for p in cands:
        if base_text:
            try:
                if _ratio(base_text, p.read_text(errors="replace")) >= _SAME_RATIO:
                    continue                          # the catch-all page again
            except OSError:
                continue
        out.append(p.resolve())
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-authpages", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("lines", help="stdout.txt lines of real pages (drops 404/000 and the soft-404 page)")
    pl.add_argument("evdir", help="the auth-pages evidence version folder")
    pf = sub.add_parser("files", help="paths of page bodies that differ from the soft-404 page")
    pf.add_argument("evdir", help="the auth-pages evidence version folder")
    pf.add_argument("names", nargs="*", help="only these file names (default: every page body)")
    args = ap.parse_args(argv)

    evdir = Path(args.evdir)
    if args.cmd == "lines":
        for ln in real_lines(evdir):
            print(ln)
    else:
        for p in real_files(evdir, args.names):
            print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
