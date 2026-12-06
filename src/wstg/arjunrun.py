"""wstg-arjun: hidden-parameter discovery with Arjun on the endpoints already found.

    wstg-arjun --base URL --katana DIR --har DIR --out DIR [--max N] [--rate N] [--pause S] --agree

Picks the GET endpoints of the base host from the crawl (katana-crawl) and the browser capture
(har-browse) - pages and API paths, not static files, not logout/delete-like paths - up to
--max, preferring ones that already take a query or look dynamic. Runs Arjun on them (GET,
the large word list, a few threads, a request rate limit, redirects not followed; never
--passive, which would ask third-party archives) and writes into --out:

    targets.txt          the URLs given to Arjun
    arjun.log            Arjun's progress output
    arjun.json           Arjun's own JSON (only URLs where it found something)
    hidden-params.json   {"base", "endpoints": [{"url", "query": [[n, v]...], "known": [...],
                          "hidden": [...]}]} - the file the probes read (--arjun DIR)

and prints one line per endpoint. Arjun is a separate program: it uses http(s)_proxy from the
environment, but it resolves the host name itself, so an origin-direct tag (WSTG_RESOLVE) is
refused rather than silently scanning through the CDN.

Exit codes: 0 done, 2 usage, 3 Arjun missing / origin-direct, 4 nothing to read (no crawl or
capture with an endpoint of the host), Arjun's own code when it failed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import entrypoints as ep
from . import har as harmod
from . import session as se

ARJUN = "arjun"
MAX_ENDPOINTS = 25
DEFAULT_RATE = 10                 # requests per second
THREADS = 2
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_DYNAMIC_RE = re.compile(r"(?i)(\.(php|aspx?|jsp|do|action|cgi|pl|py|rb)$|/api/|/v\d+/|/[^./]+$)")


def endpoints(base: str, katana: Path | None, har: Path | None) -> list[dict]:
    """[{"url": scheme://host/path, "query": [(n, v)...]}] of the base host, deduplicated by
    path template, most promising first."""
    sp = urlsplit(base)
    host, origin = (sp.hostname or "").lower(), f"{sp.scheme}://{sp.netloc}"
    urls = []
    kat = (katana / "katana.txt") if katana else None
    if kat and kat.is_file():
        urls += [ln.split()[0] for ln in kat.read_text(errors="replace").splitlines() if "://" in ln]
    for f in ep._files(har):
        if f.suffix.lower() != ".har" or se.DEDICATED_ROLE_RE.match(harmod._role(f.name)):
            continue
        for e in harmod._load(f) or []:
            req = e.get("request") or {}
            if str(req.get("method", "")).upper() == "GET":
                urls.append(str(req.get("url", "")))
    seen: dict[str, dict] = {}
    for u in urls:
        p = urlsplit(u)
        if (p.hostname or "").lower() != host or p.netloc != sp.netloc or p.scheme != sp.scheme:
            continue
        path = p.path or "/"
        if harmod._STATIC_RE.search(path) or ep.STATE_PATH_RE.search(path) or se.LOGOUT_PATH_RE.search(path):
            continue
        key = harmod._template(path)
        pairs = parse_qsl(p.query, keep_blank_values=True)
        cur = seen.get(key)
        if cur is None or (pairs and not cur["query"]):
            seen[key] = {"url": f"{origin}{path}", "query": pairs}
    out = list(seen.values())
    out.sort(key=lambda e: (not e["query"], not _DYNAMIC_RE.search(urlsplit(e["url"]).path), e["url"]))
    return out


def load(folder: Path | None) -> list[dict]:
    """The endpoints with hidden parameters from a hidden-params evidence folder ([] when absent)."""
    if not folder:
        return []
    f = folder / "hidden-params.json"
    try:
        doc = json.loads(f.read_text())
    except (OSError, ValueError):
        return []
    return [e for e in doc.get("endpoints") or [] if e.get("hidden")]


def run(args) -> int:
    if not args.agree:
        print("wstg-arjun sends many requests with guessed parameters: confirm the owner agreed (--agree)",
              file=sys.stderr)
        return 2
    if os.environ.get("WSTG_RESOLVE"):
        print("this tag runs origin-direct (WSTG_RESOLVE), but Arjun resolves the host name itself and would "
              "reach the public address instead; run hidden-params under a tag without an origin IP",
              file=sys.stderr)
        return 3
    exe = shutil.which(ARJUN)
    if not exe:
        print("arjun is not installed (apt install arjun; scripts/setup-kali.sh installs it)", file=sys.stderr)
        return 3
    base = args.base.rstrip("/")
    eps = endpoints(base, Path(args.katana) if args.katana else None, Path(args.har) if args.har else None)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if not eps:
        print("nothing to read: no crawl or capture with an endpoint of this host", file=sys.stderr)
        return 4
    skipped = eps[args.max:]
    eps = eps[:args.max]
    (out / "targets.txt").write_text("".join(e["url"] + "\n" for e in eps))
    raw = out / "arjun.json"
    argv = [exe, "-i", str(out / "targets.txt"), "-oJ", str(raw), "-m", "GET", "-t", str(THREADS),
            "--rate-limit", str(args.rate), "-T", "15", "--disable-redirects"]
    if args.pause:
        argv += ["-d", str(args.pause)]                 # Arjun then uses one thread
    print(f"# Arjun on {len(eps)} endpoint(s) of {urlsplit(base).hostname}"
          + (f", {len(skipped)} more over --max {args.max} not tried" if skipped else "")
          + f"; GET, rate limit {args.rate}/s; no passive sources", flush=True)
    for e in skipped:
        print(f"#   not tried (over --max): {e['url']}")
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = _ANSI_RE.sub("", r.stdout.decode("utf-8", "replace"))
    (out / "arjun.log").write_text(log)                  # Arjun's own progress lines, kept apart
    if r.returncode != 0:
        print(log[-2000:], file=sys.stderr)
        print(f"arjun ended with exit code {r.returncode}", file=sys.stderr)
        return r.returncode
    if not raw.is_file():
        raw.write_text("{}\n")                        # Arjun writes it only when it found something
    try:
        found = json.loads(raw.read_text())
    except ValueError as e:
        print(f"arjun.json cannot be read: {e}", file=sys.stderr)
        return 1
    result = []
    for e in eps:
        params = (found.get(e["url"]) or {}).get("params") or []
        known = [n for n, _ in e["query"]]
        result.append({"url": e["url"], "query": [list(p) for p in e["query"]], "known": known,
                       "hidden": [p for p in params if p not in known]})
    (out / "hidden-params.json").write_text(json.dumps({"base": base, "endpoints": result}, indent=1))
    total = 0
    for e in result:
        total += len(e["hidden"])
        print(f"{'HIDDEN' if e['hidden'] else 'none  '} {e['url']}"
              + (f"  {', '.join(e['hidden'])}" if e["hidden"] else ""))
    print(f"# {total} hidden parameter(s) on {sum(1 for e in result if e['hidden'])} of {len(result)} endpoint(s); "
          "the active probes (wstg-inject, wstg-ssrf, wstg-redir) test them too")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-arjun", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (optional)")
    ap.add_argument("--har", help="har-browse evidence version folder (optional)")
    ap.add_argument("--out", required=True, help="folder for targets.txt, arjun.json, hidden-params.json")
    ap.add_argument("--max", type=int, default=MAX_ENDPOINTS, help="endpoints to try at most")
    ap.add_argument("--rate", type=int, default=DEFAULT_RATE, help="requests per second at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests (one thread)")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
