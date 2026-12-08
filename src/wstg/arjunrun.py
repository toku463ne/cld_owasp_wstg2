"""wstg-arjun: hidden-parameter discovery with Arjun on the endpoints already found.

    wstg-arjun --base URL --katana DIR --har DIR --out DIR [--resume DIR] [--max N] [--rate N]
               [--pause S] [--budget SECONDS] --agree

Picks the GET endpoints of the base host from the crawl (katana-crawl) and the browser capture
(har-browse) - pages and API paths, not static files, not logout/delete-like paths - up to
--max, preferring ones that already take a query or look dynamic. Runs Arjun on them (GET,
the large word list, a few threads, a request rate limit, redirects not followed; never
--passive, which would ask third-party archives), one endpoint at a time, and writes into --out:

    targets.txt          the URLs given to Arjun
    arjun.log            Arjun's progress output
    arjun.json           Arjun's own JSON (only URLs where it found something)
    hidden-params.json   {"base", "endpoints": [{"url", "query": [[n, v]...], "known": [...],
                          "hidden": [...]}], "not_tried": [{"url", "why"}]} - the file the probes
                          read (--arjun DIR); rewritten after each endpoint

An endpoint takes about a hundred requests; with --pause 1 that is two minutes or more, so the
run keeps to --budget seconds (below the collection's time limit, see catalog hidden-params):
the endpoints it had no time for are listed as not tried, most promising ones having gone
first, instead of the whole run being killed and every result lost.

With --resume DIR (the collection's {resume} folder, kept between runs until one is stored
complete) each endpoint Arjun finished is also kept there, so a run stopped part way - a
worker restart, a stop, the time limit - goes on from the next endpoint instead of starting
over. The kept results are used only when the base URL, the endpoint list and the rate /
pause / max settings are the same; an endpoint where Arjun failed is tried again.

and prints one line per endpoint. Arjun is a separate program: it uses http(s)_proxy from the
environment, but it resolves the host name itself, so an origin-direct tag (WSTG_RESOLVE) is
refused rather than silently scanning through the CDN.

Exit codes: 0 done, 2 usage, 3 Arjun missing / origin-direct, 4 nothing to read (no crawl or
capture with an endpoint of the host), Arjun's own code when it failed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import entrypoints as ep
from . import har as harmod
from . import session as se

ARJUN = "arjun"
MAX_ENDPOINTS = 25
DEFAULT_RATE = 10                 # requests per second
THREADS = 2
DEFAULT_BUDGET = 3300             # seconds; the catalog's hidden-params timeout is 3600
MIN_LEFT = 60                     # do not start an endpoint with less time than this left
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
    common = ["-m", "GET", "-t", str(THREADS), "--rate-limit", str(args.rate), "-T", "15", "--disable-redirects"]
    if args.pause:
        common += ["-d", str(args.pause)]               # Arjun then uses one thread
    print(f"# Arjun on {len(eps)} endpoint(s) of {urlsplit(base).hostname}, one at a time"
          + (f", {len(skipped)} more over --max {args.max} not tried" if skipped else "")
          + f"; GET, rate limit {args.rate}/s; time budget {args.budget} s; no passive sources", flush=True)
    for e in skipped:
        print(f"#   not tried (over --max): {e['url']}")
    t0, logs, found, errors = time.monotonic(), [], {}, []
    done: list[dict] = []
    not_tried = [{"url": e["url"], "why": f"over --max {args.max}"} for e in skipped]
    resume = Path(args.resume) if getattr(args, "resume", None) else None
    key = _key(base, eps, args)
    kept = _load_resume(resume, key)
    if kept:
        done, found, logs = kept["done"], kept["found"], kept["logs"]
        print(f"# {len(done)} endpoint(s) already done in an earlier run, going on from there", flush=True)
    already = {d["url"] for d in done}

    def write() -> None:
        tmp = out / "hidden-params.json.tmp"
        tmp.write_text(json.dumps({"base": base, "endpoints": done, "not_tried": not_tried + left_over}, indent=1))
        tmp.rename(out / "hidden-params.json")
        (out / "arjun.json").write_text(json.dumps(found, indent=1))
        (out / "arjun.log").write_text("".join(logs))  # Arjun's own progress lines, kept apart

    left_over: list[dict] = []
    for n, e in enumerate(eps):
        if e["url"] in already:
            continue
        left = args.budget - (time.monotonic() - t0)
        if left < MIN_LEFT:
            left_over = [{"url": x["url"], "why": f"time budget of {args.budget} s used up"}
                         for x in eps[n:] if x["url"] not in already]
            break
        raw = out / f".arjun-{n:02d}.json"
        try:
            r = subprocess.run([exe, "-u", e["url"], "-oJ", str(raw), *common], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=left)
            text, code = r.stdout.decode("utf-8", "replace"), r.returncode
        except subprocess.TimeoutExpired as x:
            logs.append(_ANSI_RE.sub("", (x.stdout or b"").decode("utf-8", "replace")))
            left_over = [{"url": x2["url"], "why": f"time budget of {args.budget} s used up"
                          + (" while Arjun ran on it" if k == 0 else "")}
                         for k, x2 in enumerate(x3 for x3 in eps[n:] if x3["url"] not in already)]
            raw.unlink(missing_ok=True)
            break
        logs.append(f"### {e['url']}\n" + _ANSI_RE.sub("", text))
        params = []
        if raw.is_file():                                # Arjun writes it only when it found something
            try:
                got = json.loads(raw.read_text())
                found.update(got)
                params = (got.get(e["url"]) or {}).get("params") or []
            except ValueError:
                pass
            raw.unlink()
        known = [k for k, _ in e["query"]]
        hidden = [p for p in params if p not in known]
        if code != 0:
            errors.append(code)
            print(f"error  {e['url']}  (arjun exit code {code})", flush=True)
        else:
            print(f"{'HIDDEN' if hidden else 'none  '} {e['url']}" + (f"  {', '.join(hidden)}" if hidden else ""),
                  flush=True)
        done.append({"url": e["url"], "query": [list(p) for p in e["query"]], "known": known, "hidden": hidden,
                     **({"error": f"arjun exit code {code}"} if code != 0 else {})})
        write()
        _save_resume(resume, key, done, found, logs)
    write()
    if errors and not any(not d.get("error") for d in done):
        print("".join(logs)[-2000:], file=sys.stderr)
        print(f"arjun failed on every endpoint it was run on (exit code {errors[-1]})", file=sys.stderr)
        return errors[-1]
    for x in left_over:
        print(f"#   not tried ({x['why']}): {x['url']}")
    total = sum(len(e["hidden"]) for e in done)
    print(f"# {total} hidden parameter(s) on {sum(1 for e in done if e['hidden'])} of {len(done)} endpoint(s) tried"
          + (f"; {len(left_over)} not tried for lack of time (raise the budget, or lower WSTG_PAUSE)"
             if left_over else "")
          + "; the active probes (wstg-inject, wstg-ssrf, wstg-redir) test them too")
    return 0


RESUME_FILE = "arjun-resume.json"


def _key(base: str, eps: list[dict], args) -> str:
    """What the kept results depend on: a different endpoint list or setting starts over."""
    doc = {"base": base, "urls": [e["url"] for e in eps], "max": args.max, "rate": args.rate,
           "pause": args.pause, "threads": THREADS}
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def _load_resume(resume: Path | None, key: str) -> dict | None:
    if not resume:
        return None
    try:
        doc = json.loads((resume / RESUME_FILE).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("key") != key:
        return None
    return {"done": [d for d in doc.get("done") or [] if isinstance(d, dict) and d.get("url")],
            "found": doc.get("found") or {}, "logs": [str(x) for x in doc.get("logs") or []]}


def _save_resume(resume: Path | None, key: str, done: list[dict], found: dict, logs: list[str]) -> None:
    """The endpoints Arjun finished (a failed one is left out: tried again next time)."""
    if not resume:
        return
    resume.mkdir(mode=0o700, parents=True, exist_ok=True)
    ok = [d for d in done if not d.get("error")]
    tmp = resume / (RESUME_FILE + ".part")
    tmp.write_text(json.dumps({"key": key, "done": ok, "found": {u: v for u, v in found.items()
                                                                 if u in {d["url"] for d in ok}},
                               "logs": logs}, indent=1))
    tmp.rename(resume / RESUME_FILE)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-arjun", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (optional)")
    ap.add_argument("--har", help="har-browse evidence version folder (optional)")
    ap.add_argument("--out", required=True, help="folder for targets.txt, arjun.json, hidden-params.json")
    ap.add_argument("--resume", help="folder kept between runs: the endpoints already done are not tried again")
    ap.add_argument("--max", type=int, default=MAX_ENDPOINTS, help="endpoints to try at most")
    ap.add_argument("--rate", type=int, default=DEFAULT_RATE, help="requests per second at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests (one thread)")
    ap.add_argument("--budget", type=int, default=DEFAULT_BUDGET,
                    help="seconds the run may take; endpoints with no time left are listed as not tried")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
