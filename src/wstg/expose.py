"""Internal-address exposure check for WSTG-CONF-02 / WSTG-INFO-02.

Reads reconnaissance that was already collected - the crawl (katana-crawl) and the main
browsing capture (har-browse) - and lists the internal, non-routable addresses that the
application reveals to the client: RFC 1918 private IPs, loopback, link-local, CGNAT
(100.64.0.0/10), and IPv6 unique-local / link-local. They are reported wherever they
appear: a discovered URL, a redirect Location header, any response header value, and the
response body. A plain-HTTP redirect to such an address is called out on its own, because
it both leaks the internal host and shows the internal hop runs without TLS.

This is the gap the public-IP "origin exposure" of `wstg compare` does not cover: that one
reports only globally-routable addresses, so an internal backend IP forwarded to the
client (for example a 302 Location of `http://192.168.2.16/...` from a reverse proxy that
did not rewrite it) was never surfaced as a finding even though the crawl held it.

Reads files only and sends nothing: it is an auto-run local tool (see analysis.LOCAL_TOOLS).
A documentation address (192.0.2/198.51.100/203.0.113, 2001:db8::/32) is left out so the
project's own example data never trips it.

    wstg-expose --base URL [--katana DIR] [--har DIR] [--max N]
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import entrypoints as ep
from . import har as harmod

_V4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_V6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f:]{1,39}(?![0-9A-Fa-f:])")

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Reserved-for-documentation ranges the project itself uses in code, tests and docs.
_DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_DOC_V6 = ipaddress.ip_network("2001:db8::/32")

MAX_BODY = 200_000       # characters scanned per response body
DEFAULT_MAX = 200        # distinct exposures reported


def internal_kind(addr: str) -> str | None:
    """A label for an internal / non-routable address, or None when it is a global,
    unspecified, or documentation address (those are not an internal-topology leak)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    if ip.version == 4 and any(ip in n for n in _DOC_V4):
        return None
    if ip.version == 6 and ip in _DOC_V6:
        return None
    if ip.is_unspecified or ip.is_multicast:
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.version == 4 and ip in _CGNAT:
        return "CGNAT shared (100.64/10)"
    if ip.version == 6 and ip.is_site_local:        # fec0::/10, deprecated but still seen
        return "IPv6 site-local"
    if ip.version == 6 and ip in ipaddress.ip_network("fc00::/7"):
        return "IPv6 unique-local"
    if ip.is_private:
        return "RFC1918 private" if ip.version == 4 else "IPv6 private"
    return None


def _addrs(text: str) -> list[str]:
    """Internal addresses literal in a text, in first-seen order, de-duplicated."""
    out, seen = [], set()
    if not text:
        return out
    for m in list(_V4_RE.finditer(text)) + list(_V6_RE.finditer(text)):
        a = m.group(0)
        if a in seen:
            continue
        if internal_kind(a):
            seen.add(a)
            out.append(a)
    return out


@dataclass
class Hit:
    addr: str
    kind: str
    where: str      # human description of where it was seen
    source: str     # evidence id


def _add(hits: list[Hit], seen: set, addr: str, where: str, source: str) -> None:
    kind = internal_kind(addr)
    if not kind:
        return
    key = (addr, where, source)
    if key in seen:
        return
    seen.add(key)
    hits.append(Hit(addr, kind, where, source))


def _scan_katana(folder: Path | None, host: str, hits: list[Hit], seen: set) -> bool:
    kat = (folder / "katana.txt") if folder else None
    if not kat or not kat.is_file():
        return False
    for ln in kat.read_text(errors="replace").splitlines():
        ln = ln.strip()
        if "://" not in ln:
            continue
        url = ln.split()[0]
        p = urlsplit(url)
        h = (p.hostname or "")
        kind = internal_kind(h)
        if kind:
            scheme = p.scheme + "://" if p.scheme else ""
            _add(hits, seen, h, f"discovered URL {scheme}{h}{p.path or ''}", "katana-crawl")
    return True


def _scan_har(folder: Path | None, host: str, hits: list[Hit], seen: set) -> bool:
    if not folder:
        return False
    read = False
    for f in ep._files(folder):
        if f.suffix.lower() != ".har":
            continue
        entries = harmod._load(f)
        if entries is None:
            continue
        read = True
        for e in entries:
            req = e.get("request") or {}
            resp = e.get("response") or {}
            ru = str(req.get("url", ""))
            # Redirect Location that points at an internal host (the reverse-proxy leak).
            loc = ""
            for hdr in resp.get("headers") or []:
                name = str(hdr.get("name", "")).lower()
                val = str(hdr.get("value", ""))
                if name == "location":
                    loc = val
                    lh = urlsplit(val).hostname or ""
                    if internal_kind(lh):
                        plain = " over plain HTTP" if val.lower().startswith("http://") else ""
                        _add(hits, seen, lh, f"redirect Location on {ru} -> {val}{plain}", "har-browse")
                else:
                    for a in _addrs(val):
                        _add(hits, seen, a, f"response header '{hdr.get('name')}' on {ru}", "har-browse")
            # Response body (text only; har._load keeps decoded text bodies).
            body = ((resp.get("content") or {}).get("text") or "")[:MAX_BODY]
            for a in _addrs(body):
                _add(hits, seen, a, f"response body of {ru}", "har-browse")
    return read


def run(args) -> int:
    host = (urlsplit(args.base).hostname or "").lower() if args.base else ""
    hits: list[Hit] = []
    seen: set = set()
    read_kat = _scan_katana(Path(args.katana) if args.katana else None, host, hits, seen)
    read_har = _scan_har(Path(args.har) if args.har else None, host, hits, seen)

    print(f"# internal-address exposure check on {host or '(host unknown)'}; "
          "reads the crawl and the browsing capture, sends nothing")
    if not read_kat and not read_har:
        print("\n(nothing to read: collect katana-crawl, or capture har-browse)")
        return 4

    hits.sort(key=lambda h: (ipaddress.ip_address(h.addr).version,
                             int(ipaddress.ip_address(h.addr)), h.source, h.where))
    shown = hits[:args.max]
    over = len(hits) - len(shown)
    for h in shown:
        print(f"- {h.addr} ({h.kind}): {h.where} [{h.source}]")
    if over > 0:
        print(f"  ... and {over} more (over the limit of {args.max})")

    uniq = sorted({h.addr for h in hits}, key=lambda a: (ipaddress.ip_address(a).version,
                                                         int(ipaddress.ip_address(a))))
    if uniq:
        print(f"\n# verdict: {len(uniq)} internal address(es) exposed to the client "
              f"({', '.join(uniq)}); internal network topology is leaked (WSTG-CONF-02 / WSTG-INFO-02). "
              "A plain-HTTP internal redirect also shows the internal hop runs without TLS.")
    else:
        print("\n# verdict: no internal address exposed in the crawl or the capture.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-expose", description="Internal-address exposure check (local, files only)")
    ap.add_argument("--base", default="", help="base URL of the target (for the host label)")
    ap.add_argument("--katana", help="katana-crawl evidence folder")
    ap.add_argument("--har", help="har-browse evidence folder")
    ap.add_argument("--max", type=int, default=DEFAULT_MAX, help="most exposures to list")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
