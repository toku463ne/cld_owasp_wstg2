"""Host header injection probe for WSTG-INPV-17 step 2.

Extends the single-request host-header-probe (step 1) across several candidate paths and
several forging headers, and detects where a forged host marker is reflected:

  Host: <marker>                 override the Host header
  X-Forwarded-Host: <marker>     the common reverse-proxy override (Host kept real)
  X-Host / X-Forwarded-Server    other proxy host headers
  Forwarded: host=<marker>       the RFC 7239 header
  duplicate Host                 a second Host header (front/back-end disagreement)
  absolute-URI request line      GET http://<marker>/path (Host kept real)

For each request it looks for the marker in the Location header (an open redirect to the
attacker), any other response header, or an absolute URL in the body (a generated link,
e.g. a reset link) - any of these is SUSPECTED-host-injection: the app trusts the Host.

With --agree-cache it also runs a cache-poisoning check against a UNIQUE cache-buster URL
(so only a URL nobody else requests is ever poisoned): send the forged header with
`?wstgcb=<rand>`, then a clean request to the same URL; if the clean response carries the
marker, an unkeyed Host poisoned the cache.

Only the host of --base is contacted (a forged Host header never changes the connection
target). GET only; redirects are not followed; TLS is not verified. Sends active requests,
so it needs --agree. The password-reset email link stays a manual, out-of-band check.

    wstg-host --base URL [--katana DIR] [--path P ...]
              (--list | --all | --request N ...) [--agree] [--agree-cache]
              [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import re
import secrets
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import har as harmod
from .rawreq import _connect   # CONNECT-tunnel socket, so forged bytes survive a proxy

MAX_PATHS = 25
READ_BYTES = 64 * 1024
TIMEOUT = 15.0
SEED_PATHS = ("/", "/login", "/password-reset", "/reset-password", "/forgot-password", "/account")


# ---- candidate paths ---------------------------------------------------------------

def _paths_from_katana(katana: Path | None) -> list[str]:
    out: list[str] = []
    if not katana:
        return out
    try:
        lines = (katana / "katana.txt").read_text(errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        line = line.strip()
        if line:
            p = urlsplit(line).path or "/"
            out.append(harmod._template(p))
    return out


def candidates(katana: Path | None, extra: list[str], cap: int = MAX_PATHS) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for p in list(extra) + list(SEED_PATHS) + _paths_from_katana(katana):
        p = p if p.startswith("/") else "/" + p
        key = harmod._template(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
        if len(out) >= cap:
            break
    return out


# ---- raw sender (returns headers and body so the marker can be found) ---------------

@dataclass
class Answer:
    status: int | None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    error: str = ""

    def header(self, name: str) -> str:
        return next((v for n, v in self.headers if n.lower() == name.lower()), "")


def _build(method: str, path: str, headers: list[tuple[str, str]]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1"] + [f"{n}: {v}" for n, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")


def send(host: str, port: int, tls: bool, method: str, path: str,
         headers: list[tuple[str, str]], timeout: float = TIMEOUT, proxy: str = "") -> Answer:
    try:
        s = _connect(host, port, tls, timeout, proxy)
    except OSError as e:
        return Answer(None, error=f"connect: {e}")
    try:
        s.sendall(_build(method, path, headers))
        buf, got = b"", 0
        while got < READ_BYTES:
            b = s.recv(8192)
            if not b:
                break
            buf += b
            got += len(b)
    except OSError as e:
        return Answer(None, error=f"io: {e}")
    finally:
        try:
            s.close()
        except OSError:
            pass
    if not buf:
        return Answer(None, error="no data")
    head, _, body = buf.partition(b"\r\n\r\n")
    text = head.decode("latin-1", "replace").split("\r\n")
    first = text[0].split(None, 2)
    if len(first) < 2 or not first[1].isdigit():
        return Answer(None, error=f"not HTTP: {text[0][:60]!r}")
    hdrs = []
    for line in text[1:]:
        if ":" in line:
            n, v = line.split(":", 1)
            hdrs.append((n.strip(), v.strip()))
    return Answer(int(first[1]), hdrs, body.decode("latin-1", "replace"))


# ---- forging variants --------------------------------------------------------------

def _variants(real_host: str, marker: str, path: str):
    """(label, method, path, headers) for each forging technique. `marker` is a host-like
    value; the base headers always include a real Host so the request still routes."""
    base = [("User-Agent", "wstg-host/1.0"), ("Accept", "*/*"), ("Connection", "close")]
    return [
        ("host-override", "GET", path, [("Host", marker)] + base),
        ("x-forwarded-host", "GET", path, [("Host", real_host), ("X-Forwarded-Host", marker)] + base),
        ("x-host", "GET", path, [("Host", real_host), ("X-Host", marker)] + base),
        ("x-forwarded-server", "GET", path, [("Host", real_host), ("X-Forwarded-Server", marker)] + base),
        ("forwarded", "GET", path, [("Host", real_host), ("Forwarded", f"host={marker}")] + base),
        ("duplicate-host", "GET", path, [("Host", real_host), ("Host", marker)] + base),
        ("absolute-uri", "GET", f"http://{marker}{path}", [("Host", real_host)] + base),
    ]


@dataclass
class Finding:
    path: str
    verdict: str                 # SUSPECTED-host-injection | SUSPECTED-cache-poison | clean | info
    detail: str
    sent: int = 0


def _where(a: Answer, marker: str) -> str:
    loc = a.header("location")
    if marker.lower() in loc.lower():
        return f"Location: {loc[:80]}"
    for n, v in a.headers:
        if n.lower() != "location" and marker.lower() in v.lower():
            return f"{n}: {v[:80]}"
    m = re.search(r"https?://[^\s\"'<>]*" + re.escape(marker), a.body, re.I)
    if m:
        return f"body: {m.group(0)[:80]}"
    return ""


def probe_path(host, port, tls, path, marker, pause, should_stop, proxy="") -> Finding:
    hits, sent, answered, last_err = [], 0, 0, ""
    for label, method, p, headers in _variants(host, marker, path):
        if should_stop():
            break
        if pause and sent:
            time.sleep(pause)
        a = send(host, port, tls, method, p, headers, proxy=proxy)
        sent += 1
        if a.status is None:
            last_err = a.error or last_err
            continue
        answered += 1
        where = _where(a, marker)
        if where:
            hits.append(f"{label} -> {where}")
    if hits:
        return Finding(path, "SUSPECTED-host-injection", "; ".join(hits[:4]), sent)
    if answered == 0:
        # no variant reached the server: not a "clean" pass (the judge must not read it as one)
        return Finding(path, "info", f"no variant answered ({last_err or 'no response'})", sent)
    return Finding(path, "clean", "the forged host marker was not reflected", sent)


def probe_cache(host, port, tls, path, marker, pause, should_stop, proxy="") -> Finding:
    """Poison only a unique cache-buster URL, then read it clean."""
    cb = "wstgcb" + secrets.token_hex(4)
    sep = "&" if "?" in path else "?"
    url = f"{path}{sep}{cb}=1"
    base = [("User-Agent", "wstg-host/1.0"), ("Accept", "*/*"), ("Connection", "close")]
    poison = send(host, port, tls, "GET", url, [("Host", host), ("X-Forwarded-Host", marker)] + base, proxy=proxy)
    sent = 1
    if poison.status is None:
        return Finding(path, "info", f"cache: {poison.error}", sent)
    if pause:
        time.sleep(pause)
    clean = send(host, port, tls, "GET", url, [("Host", host)] + base, proxy=proxy)
    sent += 1
    if clean.status is not None and _where(clean, marker):
        return Finding(path, "SUSPECTED-cache-poison",
                       f"a clean request to {url} returned the forged marker ({_where(clean, marker)})", sent)
    return Finding(path, "clean", f"no cache poisoning on {url}", sent)


# ---- CLI ---------------------------------------------------------------------------

def run(args) -> int:
    base = args.base.rstrip("/")
    sp = urlsplit(base)
    host = (sp.hostname or "").lower()
    tls = sp.scheme == "https"
    port = sp.port or (443 if tls else 80)
    cands = candidates(Path(args.katana) if args.katana else None, args.path or [], args.max)
    marker = "wstghost" + secrets.token_hex(4) + ".example"

    print(f"# Host header injection probe (WSTG-INPV-17) on {host}:{port}; forged host marker "
          f"{marker}; GET only; redirects not followed")
    print(f"# {len(cands)} path(s) x {len(_variants(host, marker, '/'))} forging headers"
          + ("; cache-poisoning check on" if args.agree_cache else "; cache-poisoning check off (--agree-cache)"))

    if args.list:
        for i, p in enumerate(cands, 1):
            print(f"{i}\tGET\t{p}\t(host-inject)")
        if not cands:
            print("(no path: give --path or collect katana-crawl; the seed paths are still probed)")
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
        print("this sends forged-Host requests (a WAF may flag them); pass --agree", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    suspected = answered = 0
    for pos, n in enumerate(sorted(chosen), 1):
        if should_stop():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        path = cands[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe_path(host, port, tls, path, marker, args.pause, should_stop, args.proxy)
        print(f"\n[{pos}/{len(chosen)}] #{n} GET {path}", flush=True)
        if f.verdict != "info":
            answered += 1
        if f.verdict.startswith("SUSPECTED"):
            suspected += 1
        print(f"    => {f.verdict}: {f.detail} [{f.sent} requests]", flush=True)
        if args.agree_cache and not should_stop():
            c = probe_cache(host, port, tls, path, marker, args.pause, should_stop, args.proxy)
            if c.verdict.startswith("SUSPECTED"):
                suspected += 1
            print(f"    cache: {c.verdict} - {c.detail} [{c.sent} requests]", flush=True)

    if chosen and not answered:
        print(f"no request to {host} got an answer; check the scope and collect again", file=sys.stderr)
        return 4
    print(f"\n# verdict: {suspected} SUSPECTED lead(s). Check the password-reset email link by hand "
          "(out of band); the WSTG-INPV-17 judge decides. A forged host that is ignored is a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-host", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (seeds candidate paths)")
    ap.add_argument("--path", action="append", default=[], metavar="P",
                    help="a path that generates URLs to test (repeatable)")
    ap.add_argument("--list", action="store_true", help="list the candidate paths, send nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based path to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every candidate path")
    ap.add_argument("--max", type=int, default=MAX_PATHS, help="candidate paths at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--proxy", default="", help="HTTP proxy URL; forged-Host bytes tunnel "
                    "through it with CONNECT so they reach the origin unchanged (a raw socket "
                    "ignores http_proxy, so the proxy must be passed here)")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (sends forged-Host requests)")
    ap.add_argument("--agree-cache", action="store_true",
                    help="also run the cache-poisoning check (on a unique cache-buster URL only)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
