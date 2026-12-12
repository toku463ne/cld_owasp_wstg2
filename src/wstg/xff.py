"""Client-supplied source-IP trust probe (WSTG-INPV-17, client-IP forging half).

Some applications read the request's client address from a client-supplied header
(X-Forwarded-For, X-Real-IP, the RFC 7239 Forwarded header) instead of the trusted
load-balancer value, and then echo it, store it, or - worse - feed it to an IP-based
decision (a login `ip` argument, an allow-list, geo/BYOD logic). When the edge does not
strip the inbound header, any caller can present any source address.

This probe sends a unique documentation-range marker IP (203.0.113.0/24, TEST-NET-3) in
each of those headers, one at a time, and reports every endpoint that echoes the marker
back in the response body or a response header while the unforged baseline did not - proof
that the application trusts a client-supplied source IP. It is read-only: GET only, no
cookies needed, only the host of --base is contacted, and the marker is a documentation
address, never a real one. Whether a reflected IP actually unlocks an IP-gated resource
stays a manual follow-up; this flags the trust itself.

    wstg-xff --base URL [--katana DIR] [--har DIR] [--max N] [--pause S]
"""
from __future__ import annotations

import argparse
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import entrypoints as ep
from . import har as harmod

DEFAULT_MAX = 15        # distinct candidate URLs (each gets a baseline + one probe per header)

# Endpoints whose name hints they echo or use the client IP: probed first so the cap keeps
# the ones most likely to reveal the trust (xml_to_json returns a WebInfo IP field, etc.).
_IP_HINT = re.compile(r"xml_to_json|webinfo|whoami|client.?ip|ipaddr|remote.?addr|/ip\b|geo|echo", re.I)

# The headers a client should never be trusted to set; each gets its own marker so the
# report can name the exact header that is honoured.
_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded")


def _marker() -> str:
    """A unique TEST-NET-3 (203.0.113.0/24) address, used once so a hit cannot be a
    coincidental match of real content."""
    return f"203.0.113.{secrets.randbelow(253) + 1}"


def _header_value(header: str, ip: str) -> str:
    return f"for={ip}" if header.lower() == "forwarded" else ip


def candidate_urls(base: str, katana: Path | None, har: Path | None) -> list[str]:
    """Distinct same-host GET URLs (with their recorded query) from the crawl and capture,
    plus the root; IP-hinting endpoints first, deduplicated by path + query parameter names."""
    sp = urlsplit(base)
    host = (sp.hostname or "").lower()
    origin = f"{sp.scheme}://{sp.netloc}"
    urls = [origin + "/"]
    kat = (katana / "katana.txt") if katana else None
    if kat and kat.is_file():
        urls += [ln.split()[0] for ln in kat.read_text(errors="replace").splitlines() if "://" in ln]
    for f in ep._files(har):
        if f.suffix.lower() == ".har":
            for e in harmod._load(f) or []:
                req = e.get("request") or {}
                if str(req.get("method", "")).upper() == "GET":
                    urls.append(str(req.get("url", "")))
    seen, out = set(), []
    for u in urls:
        p = urlsplit(u)
        if (p.hostname or "").lower() != host or harmod._STATIC_RE.search(p.path or ""):
            continue
        names = tuple(sorted({n.split("=")[0] for n in (p.query or "").split("&") if n}))
        key = (harmod._template(p.path or "/"), names)
        if key in seen:
            continue
        seen.add(key)
        out.append(origin + (p.path or "/") + (f"?{p.query}" if p.query else ""))
    out.sort(key=lambda u: 0 if _IP_HINT.search(u) else 1)
    return out


def _echoes(ans, marker: str) -> str:
    """Where the marker came back: 'body', a 'header: Name', or '' when it did not."""
    for name, value in ans.headers or []:
        if marker in str(value):
            return f"header {name}"
    if marker in (ans.body or ""):
        return "body"
    return ""


def run(args) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    urls = candidate_urls(base, Path(args.katana) if args.katana else None,
                          Path(args.har) if args.har else None)
    over = max(0, len(urls) - args.max)
    urls = urls[:args.max]
    print(f"# client-IP trust probe (X-Forwarded-For / X-Real-IP / Forwarded) on {host}; "
          "GET only, documentation-range marker IPs, no attack payload, only this host contacted")
    print(f"# {len(urls)} candidate URL(s)" + (f", {over} over the limit of {args.max}" if over else ""))
    if not urls:
        print("\n(no URL to probe: collect katana-crawl, or capture har-browse)")
        return 4

    trusted: list[str] = []
    answered = 0
    first = True
    for u in urls:
        if not first and args.pause:
            time.sleep(args.pause)
        first = False
        base_ans = ep.fetch(u)
        if base_ans.status is None:
            print(f"- {u}: no answer ({base_ans.error})")
            continue
        answered += 1
        hits = []
        for header in _HEADERS:
            marker = _marker()
            # a marker that is somehow already in the unforged response is not a trust signal
            if marker in (base_ans.body or "") or _echoes(base_ans, marker):
                marker = _marker()
            if args.pause:
                time.sleep(args.pause)
            ans = ep.fetch(u, extra_headers={header: _header_value(header, marker)})
            where = _echoes(ans, marker)
            if where and marker not in (base_ans.body or ""):
                hits.append(f"{header} (echoed in the {where})")
        label = urlsplit(u).path or "/"
        if hits:
            trusted.append(label)
            print(f"- {label} [{base_ans.status}]: TRUSTS a client source-IP header -> {'; '.join(hits)}")
        else:
            print(f"- {label} [{base_ans.status}]: not reflected")

    if not answered:
        print(f"\nno request to {host} got an answer; collect again", file=sys.stderr)
        return 4
    if trusted:
        print(f"\n# verdict: {len(trusted)} endpoint(s) trust a client-supplied source-IP header "
              "(WSTG-INPV-17); the caller can present any source address, so any IP-based decision "
              "(login ip argument, allow-list, geo/BYOD) can be influenced. Strip the inbound header "
              "at the edge and treat the IP as a hint only.")
    else:
        print("\n# verdict: no endpoint echoed a client-supplied source-IP header "
              "(it may still be used without being echoed; check IP-gated flows by hand).")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-xff",
                                 description="Client-supplied source-IP trust probe (X-Forwarded-For etc.)")
    ap.add_argument("--base", required=True, help="base URL of the target")
    ap.add_argument("--katana", help="katana-crawl evidence folder")
    ap.add_argument("--har", help="har-browse evidence folder")
    ap.add_argument("--max", type=int, default=DEFAULT_MAX, help="most candidate URLs to probe")
    ap.add_argument("--pause", type=float, default=0.0, help="seconds between requests")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
