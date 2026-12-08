"""Error-triggering probe for WSTG-ERRH-01 step 2.

Step 1 (the error-probes evidence) hits a handful of fixed URLs on the site root. This
drives errors across the endpoints the crawl and HAR actually found: for each candidate
request it resends the request with a value that commonly breaks a parser (a quote and
angle/escape characters), an oversized value, and a non-numeric value in place of each
parameter, adds a broken-JSON body for JSON requests, and asks for a random non-existent
sub-path. Every response body is scanned for disclosure markers that the untouched baseline
did not have:

  stack traces (Python/JVM/.NET/PHP), SQL engine errors, internal file paths
  (/var/www, C:\\inetpub), framework debug pages (Werkzeug, Whoops, ASP.NET), and
  language error banners (Fatal error, Warning:, Traceback)

A marker that appears only in an error response is reported as SUSPECTED-leak with the
endpoint, the trigger, and the status, across 4xx and 5xx and across JSON and HTML. It
reuses each request's captured session and contacts only the host of --base, and it only
ever repeats the request's own method (a GET stays a GET), but sending deliberately broken
input is an active probe, so the send path needs --agree. The per-WSTG judge decides; a
generic error page is a pass.

    wstg-errh --base URL [--katana DIR] [--har DIR] [--arjun DIR] (--list | --all | --request N ...)
              [--agree] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import re
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import entrypoints as ep
from . import inject as injmod
from .forge import Req, _send, _set

MAX_REQUESTS = 40

# (regex, label). Kept specific so a plain word like "error" does not fire.
_MARKERS = [
    (r"Traceback \(most recent call last\)", "python-traceback"),
    (r"\bat [\w.$]+\([\w.]+\.(?:java|kt|scala|groovy):\d+\)", "jvm-stacktrace"),
    (r"\bat [\w.<>+]+\(.*\) in .+:line \d+", "dotnet-stacktrace"),
    (r"System\.[A-Za-z.]+Exception", "dotnet-exception"),
    (r"\b(?:java|javax|org\.apache|org\.springframework)\.[\w.]+(?:Exception|Error)\b", "java-exception"),
    (r"ORA-\d{5}", "oracle-error"),
    (r"PDOException|SQLSTATE\[\w+\]", "pdo-sqlstate"),
    (r"SQL syntax|mysql_fetch|valid MySQL result|supplied argument is not a valid MySQL|"
     r"PostgreSQL.{0,40}ERROR|pg_query|SQLite3?::|sqlite3\.OperationalError|"
     r"Unclosed quotation mark|quoted string not properly terminated|"
     r"Microsoft OLE DB|ODBC .{0,30}Driver", "sql-error"),
    (r"(?:/var/www|/usr/local|/home/\w+|/srv/www|/opt/\w+)/[\w./-]+", "unix-path"),
    (r"[A-Za-z]:\\(?:inetpub|wwwroot|Windows|Users|xampp|laragon)\\[\w\\.-]+", "windows-path"),
    (r"<b>Warning</b>:|<b>Fatal error</b>:|<b>Notice</b>:|Fatal error: |Warning: \w+\(\)", "php-error"),
    (r"Whoops\\|Symfony\\Component\\[\w\\]+Exception|Illuminate\\[\w\\]+Exception|laravel", "php-framework"),
    (r"Werkzeug Debugger|Django Version:|You're seeing this error because you have|"
     r"DisallowedHost|RouteNotFoundException", "python-framework-debug"),
    (r"Server Error in '.*?' Application|Runtime Error.*ASP\.NET|<title>[^<]*Stack Trace", "aspnet-debug"),
    (r"NoMethodError|ActionController::|Rails\.root|gems/\w+", "rails-debug"),
]
_COMPILED = [(re.compile(rx, re.I), label) for rx, label in _MARKERS]


def _leaks(body: str, baseline: str) -> list[str]:
    out = []
    for rx, label in _COMPILED:
        m = rx.search(body or "")
        if m and not rx.search(baseline or ""):
            out.append(f"{label} ({m.group(0)[:50].strip()})")
    return out


# value transforms that commonly make a handler throw
_TRANSFORMS = [
    ("quote", lambda v: (v or "1") + "'\"\\<>)("),
    ("oversized", lambda v: "A" * 2048),
    ("type", lambda v: "wstg\u00a7notanumber"),
]


def candidates(base: str, katana: Path | None, har: Path | None, cap: int = MAX_REQUESTS,
               arjun: Path | None = None, zap: Path | None = None) -> list[Req]:
    return injmod.gather(base, katana, har, arjun, zap)[:cap]


def _replace(r: Req, name: str, value: str) -> ep.Answer:
    query, body_params = list(r.query), list(r.body_params)
    if any(n == name for n, _ in body_params):
        body_params, _ = _set(body_params, name, value)
    else:
        query, _ = _set(query, name, value)
    return _send(r, query, body_params, r.body_text, r.is_json)


@dataclass
class Finding:
    request: Req
    verdict: str                 # SUSPECTED-leak | clean | error
    detail: str
    sent: int = 0


def probe(r: Req, origin: str, pause: float, should_stop) -> Finding:
    try:
        baseline = _send(r, r.query, r.body_params, r.body_text, r.is_json)
    except OSError as e:
        return Finding(r, "error", f"baseline failed: {e}")
    base_body = baseline.body or ""
    hits, sent = [], 1

    def run(label, answer):
        nonlocal sent
        sent += 1
        if answer.status is None:
            return
        for leak in _leaks(answer.body or "", base_body):
            hits.append(f"{label} [{answer.status}] -> {leak}")

    for name in r.names[:6]:
        cur = dict(r.query).get(name) or dict(r.body_params).get(name, "")
        for label, make in _TRANSFORMS:
            if should_stop():
                break
            if pause:
                time.sleep(pause)
            try:
                run(f"{name}:{label}", _replace(r, name, make(cur)))
            except OSError:
                sent += 1
    if r.is_json and not should_stop():
        if pause:
            time.sleep(pause)
        try:
            run("broken-json", _send(r, r.query, r.body_params, '{"wstg": ', True))
        except OSError:
            sent += 1
    if not should_stop():
        path = urlsplit(r.url).path.rstrip("/")
        nf = f"{origin}{path}/wstg-no-such-{secrets.token_hex(3)}"
        try:
            run("not-found", ep.fetch(nf, cookie=r.cookie))
        except OSError:
            sent += 1

    if hits:
        # de-duplicate by the leak label, keep the first trigger that showed it
        seen, uniq = set(), []
        for h in hits:
            key = h.split("-> ", 1)[-1].split(" (")[0]
            if key not in seen:
                seen.add(key)
                uniq.append(h)
        return Finding(r, "SUSPECTED-leak", "; ".join(uniq[:5]), sent)
    return Finding(r, "clean", "errors returned generic pages (no disclosure marker)", sent)


def run(args) -> int:
    base = args.base.rstrip("/")
    sp = urlsplit(base)
    host = (sp.hostname or "").lower()
    origin = f"{sp.scheme}://{sp.netloc}"
    cands = candidates(base, Path(args.katana) if args.katana else None,
                       Path(args.har) if args.har else None, args.max,
                       Path(args.arjun) if args.arjun else None,
                       Path(args.zap) if getattr(args, "zap", None) else None)

    print(f"# error-handling probe (WSTG-ERRH-01) on {host}; {len(cands)} endpoint(s); "
          "quote/oversized/type triggers + broken JSON + a non-existent path; the request's own method only")

    if args.list:
        for i, r in enumerate(cands, 1):
            print(f"{i}\t{r.method}\t{r.template}\t{','.join(r.names) or '-'}")
        if not cands:
            print("(no request found; collect katana-crawl or har-browse first)")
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
        print("this sends deliberately broken input (a WAF may flag it); pass --agree", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    suspected = answered = 0
    for pos, n in enumerate(sorted(chosen), 1):
        if should_stop():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        r = cands[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe(r, origin, args.pause, should_stop)
        print(f"\n[{pos}/{len(chosen)}] #{n} {r.method} {r.template}", flush=True)
        if f.verdict != "error":
            answered += 1
        if f.verdict == "SUSPECTED-leak":
            suspected += 1
        print(f"    => {f.verdict}: {f.detail} [{f.sent} requests]", flush=True)

    if chosen and not answered:
        print(f"no request to {host} got an answer; check the scope and collect again", file=sys.stderr)
        return 4
    print(f"\n# verdict: {suspected} endpoint(s) with a disclosure marker. The WSTG-ERRH-01 judge decides; "
          "a generic error page across 4xx/5xx and API/front-end is a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-errh", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder")
    ap.add_argument("--har", help="har-browse evidence version folder")
    ap.add_argument("--arjun", help="hidden-params evidence version folder (optional): Arjun\'s hidden parameters")
    ap.add_argument("--zap", help="zap-report evidence version folder (optional): the requests ZAP found")
    ap.add_argument("--list", action="store_true", help="list the endpoints, send nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based endpoint to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every endpoint")
    ap.add_argument("--max", type=int, default=MAX_REQUESTS, help="endpoints at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (it sends broken input)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
