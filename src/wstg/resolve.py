"""The origin-direct resolve seam.

For the origin-direct run - reaching the web server directly, around the WAF/CDN,
to check that the origin refuses connections that do not come through the CDN - a
tag carries an origin IP. The runner turns that into a `host:port:ip` override
(curl's `--resolve` shape) and puts it in the subprocess environment as
`WSTG_RESOLVE`. Every Python sender then connects to that IP while the URL, the
`Host` header and the TLS SNI stay the host name: only name resolution changes.

`install_from_env()` is the one seam - it patches `socket.getaddrinfo` once so that
urllib (`entrypoints.fetch`), `http.client`, raw sockets and anything else that
resolves the host name all reach the origin IP. The `wstg` package installs it on
import when `WSTG_RESOLVE` is set, so only the per-job subprocess (which inherits
the variable) is affected, never the long-lived web or worker process.

External binaries that do their own resolution (curl, ffuf, nikto) are not covered
here; give them `--resolve host:port:ip` from `WSTG_RESOLVE` where it matters.
"""

from __future__ import annotations

import ipaddress
import os
import socket

ENV = "WSTG_RESOLVE"


class ResolveError(Exception):
    pass


def normalize_ip(ip: str) -> str:
    """The origin IP as a plain address string, or raise. Brackets on an IPv6
    literal are accepted and dropped."""
    ip = (ip or "").strip()
    if ip.startswith("[") and ip.endswith("]"):
        ip = ip[1:-1]
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise ResolveError(f"not an IP address: {ip!r}") from None


def entry(host: str, port: int, ip: str) -> str:
    """One `host:port:ip` override entry (an IPv6 IP is bracketed, as curl wants)."""
    ip = normalize_ip(ip)
    if ":" in ip:
        ip = f"[{ip}]"
    return f"{host.lower()}:{int(port)}:{ip}"


def parse(spec: str) -> dict[tuple[str, int], str]:
    """{(host, port): ip} from a `host:port:ip[,host:port:ip...]` spec. A `+host:...`
    (curl's form) is read like `host:...`. Bad entries are skipped."""
    out: dict[tuple[str, int], str] = {}
    for part in (spec or "").replace("\n", ",").split(","):
        part = part.strip().lstrip("+")
        if not part:
            continue
        # host:port:ip, where ip may be a bracketed IPv6 literal holding colons.
        try:
            host, port, ip = part.split(":", 2)
            out[(host.lower(), int(port))] = normalize_ip(ip)
        except (ValueError, ResolveError):
            continue
    return out


_original = None     # the real socket.getaddrinfo, kept so install can be undone or redone


def install(spec: str) -> bool:
    """Patch `socket.getaddrinfo` so a host:port in `spec` resolves to its override
    IP, leaving every other name untouched. Idempotent: calling it again replaces
    the override map and always wraps the real resolver, never a previous patch.
    Returns True when at least one override is active."""
    global _original
    if _original is None:
        _original = socket.getaddrinfo
    base = _original
    overrides = parse(spec)
    if not overrides:
        socket.getaddrinfo = base      # clear any earlier patch
        return False

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002
        name = (host or "").lower()
        key = (name, port) if isinstance(port, int) else None
        ip = overrides.get(key) if key else None
        if ip is None and isinstance(port, int):
            ip = overrides.get((name, 0))      # host:0:ip = any port on that host
        if ip is not None:
            return base(ip, port, family, type, proto, flags)
        return base(host, port, family, type, proto, flags)

    getaddrinfo.overrides = overrides          # type: ignore[attr-defined]
    socket.getaddrinfo = getaddrinfo
    return True


def active() -> dict[tuple[str, int], str]:
    """The override map currently installed (empty when none)."""
    return dict(getattr(socket.getaddrinfo, "overrides", {}))


def install_from_env() -> bool:
    """Install from `WSTG_RESOLVE`; a no-op when it is empty or unset."""
    return install(os.environ.get(ENV, ""))
