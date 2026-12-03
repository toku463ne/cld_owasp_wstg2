"""WebSocket handshake probe for WSTG-CLNT-10 step 2.

WSTG-CLNT-10 asks for secure transport (wss://), an Origin check and authentication at the
handshake, and per-message authorization. Step 1 greps the scripts for WebSocket usage; this
takes each ws(s):// endpoint on the target host and drives the handshake:

  insecure-transport   the endpoint is ws:// (plaintext);
  no-origin-check      the server returns 101 Switching Protocols to a handshake carrying a
                       forged Origin - a cross-site page could open it (cross-site WebSocket
                       hijacking) when the session rides on a cookie;
  handshake-no-auth    the handshake is accepted with no session cookie at all (the endpoint
                       may be public, or it authorises per message - confirm by hand).

It opens the handshake with a forged Origin and closes immediately without sending any
message, and contacts only ws(s) endpoints on the host of --base (others are skipped for
scope). It reuses the captured session cookie so an authenticated endpoint completes. The
handshake sends nothing and changes nothing, so it needs no --agree. Per-message
authorization and input validation - the easy-to-miss part - stay a manual test in the
browser's DevTools WS panel. The per-WSTG judge decides.

    wstg-ws --base URL [--assets DIR] [--har DIR] [--ws URL ...] (--list | --all)
            [--pause S] [--stop-file F]
"""
from __future__ import annotations

import argparse
import base64
import functools
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import reflect as reflmod
from .rawreq import _connect   # CONNECT-tunnel socket, so the handshake survives a proxy

_WS_RE = re.compile(r"""wss?://[^\s"'<>)\\]+""", re.I)
SUFFIXES = {".js", ".mjs", ".html", ".htm"}
MAX_ENDPOINTS = 20


def find_endpoints(assets: Path | None, host: str, extra: list[str]) -> list[str]:
    """ws(s):// URLs on `host` from the collected scripts, plus any given on the CLI."""
    out, seen = [], set()

    def add(u: str):
        u = u.rstrip('",;)')
        sp = urlsplit(u)
        if sp.scheme not in ("ws", "wss") or (sp.hostname or "").lower() != host:
            return
        key = (sp.scheme, sp.netloc, sp.path)
        if key not in seen:
            seen.add(key)
            out.append(u)
    for u in extra:
        add(u)
    if assets:
        for p in sorted(assets.rglob("*")):
            if p.is_file() and p.suffix.lower() in SUFFIXES:
                try:
                    text = p.read_text(errors="replace")
                except OSError:
                    continue
                for m in _WS_RE.finditer(text):
                    add(m.group(0))
    return out[:MAX_ENDPOINTS]


def _handshake(ws_url: str, origin: str, cookie: str, timeout: float = 8.0, proxy: str = "") -> dict:
    """Open a WebSocket handshake and report the status line. Injected in tests."""
    u = urlsplit(ws_url)
    secure = u.scheme == "wss"
    host = u.hostname or ""
    port = u.port or (443 if secure else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    lines = [f"GET {path} HTTP/1.1", f"Host: {u.netloc}", "Upgrade: websocket",
             "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
    if origin:
        lines.append(f"Origin: {origin}")
    if cookie:
        lines.append(f"Cookie: {cookie}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode()
    sock = None
    try:
        sock = _connect(host, port, secure, timeout, proxy)
        sock.sendall(req)
        data = sock.recv(4096).decode("latin-1", "replace")
        status = 0
        if data.startswith("HTTP/"):
            try:
                status = int(data.split(" ", 2)[1])
            except (IndexError, ValueError):
                status = 0
        return {"status": status, "accepted": status == 101, "error": ""}
    except Exception as e:   # noqa: BLE001 - surface any connect/TLS failure as text
        return {"status": 0, "accepted": False, "error": str(e).splitlines()[0]}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe(url: str, forged_origin: str, cookie: str, handshake=_handshake) -> tuple[str, list[str]]:
    """(verdict, flags) for one endpoint."""
    flags = []
    if urlsplit(url).scheme == "ws":
        flags.append("insecure-transport")
    r_auth = handshake(url, forged_origin, cookie)
    if r_auth.get("error") and not r_auth.get("accepted"):
        # try once more without cookie to tell "down" from "rejected"
        r_noauth = handshake(url, forged_origin, "")
        if r_noauth.get("error"):
            return "error:" + (r_auth.get("error") or ""), flags
    else:
        r_noauth = handshake(url, forged_origin, "")
    if r_auth.get("accepted"):
        flags.append("no-origin-check")
        if r_noauth.get("accepted"):
            flags.append("handshake-no-auth")
    danger = any(f in ("insecure-transport", "no-origin-check") for f in flags)
    return ("SUSPECTED-websocket" if danger else "ok"), flags


def run(args, handshake=_handshake) -> int:
    base = args.base.rstrip("/")
    sp = urlsplit(base)
    host, scheme = (sp.hostname or "").lower(), sp.scheme
    assets = Path(args.assets) if args.assets else None
    har = Path(args.har) if args.har else None
    endpoints = find_endpoints(assets, host, args.ws or [])
    _, states = reflmod.candidates(base, None, har) if har else ([], [])
    cookie, role = reflmod._cookie_for(states, scheme, host) if states else ("", "")

    print(f"# WebSocket handshake probe (WSTG-CLNT-10) on {host}; {len(endpoints)} endpoint(s)"
          + (f"; session {role}" if role else "; anonymous"))

    if args.list:
        for i, u in enumerate(endpoints, 1):
            print(f"{i}\t{u}")
        if not endpoints:
            print("(no ws(s):// endpoint on this host in the collected scripts; check DevTools Network/WS)")
        return 0

    if not args.all:
        print("give --all to probe every endpoint (see --list)", file=sys.stderr)
        return 2
    if not endpoints:
        # no WebSocket on the site: WSTG-CLNT-10 has nothing to test here (a clean pass, not a
        # failed collection). If the site does use WebSockets, collect site-assets or pass --ws.
        print("# no ws(s):// endpoint found on this host; nothing to probe (WSTG-CLNT-10 N/A).")
        return 0

    forged = f"https://wsorigin{secrets.token_hex(3)}.example"
    stop = Path(args.stop_file) if args.stop_file else None
    proxy = getattr(args, "proxy", "")
    hs = functools.partial(handshake, proxy=proxy) if proxy else handshake
    print(f"# forged Origin {forged} (non-resolving); handshake only, nothing sent on the socket.")
    danger = errors = 0
    for pos, url in enumerate(endpoints, 1):
        if stop and stop.is_file():
            print("# stopped.", flush=True)
            break
        if args.pause and pos > 1:
            time.sleep(args.pause)
        verdict, flags = probe(url, forged, cookie, hs)
        if verdict.startswith("error"):
            errors += 1
        elif verdict == "SUSPECTED-websocket":
            danger += 1
        detail = ", ".join(flags) if flags else "wss, forged origin rejected"
        print(f"[{pos}/{len(endpoints)}] {url}: {verdict}  ({detail})", flush=True)

    if errors and errors == len(endpoints):
        print("\n# every handshake failed to connect; verdict unknown (is the endpoint reachable?).", file=sys.stderr)
        return 4
    if danger:
        print(f"\n# SUSPECTED-websocket: {danger} endpoint(s) use plain ws:// or accept a forged Origin "
              "(cross-site WebSocket hijacking when the session is cookie-based).")
    else:
        print("\n# no endpoint used plain ws:// or accepted a forged Origin at the handshake.")
    print("# STILL MANUAL: in DevTools Network/WS, test per-message authorization and input validation "
          "(reaching another user's data). The WSTG-CLNT-10 judge (step 3) decides.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-ws", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL (only ws(s) endpoints on this host are probed)")
    ap.add_argument("--assets", help="site-assets evidence folder (scripts to find ws:// URLs in)")
    ap.add_argument("--har", help="har-browse evidence folder (for the authenticated session cookie)")
    ap.add_argument("--ws", action="append", default=[], metavar="URL", help="extra ws(s):// endpoint (repeatable)")
    ap.add_argument("--list", action="store_true", help="list endpoints, connect to none")
    ap.add_argument("--all", action="store_true", help="probe every endpoint")
    ap.add_argument("--pause", type=float, default=0, help="seconds between endpoints")
    ap.add_argument("--proxy", default="", help="HTTP proxy URL; the handshake tunnels through "
                    "it with CONNECT (a raw socket ignores http_proxy, so pass the proxy here)")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
