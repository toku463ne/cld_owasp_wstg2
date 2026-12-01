"""Anonymize AI prompts so they can be judged by a cloud AI without leaking the
target's identity, then de-anonymize the answers before importing them.

The raw prompts under ``_ai/prompts/`` are never changed. A separate step builds a
replacement map from values that are known for the target and rewrites a copy of
each prompt:

* the registrable domain of the target (``brastel.com``), which also anonymizes
  every host under it (``www.brastel.com`` -> ``www.example-target.test``);
* the domain part of every e-mail address in the prompt text;
* every public IPv4 address, by network prefix (host octet kept, so the AI can
  still tell two addresses on one network apart);
* the organization name read from the domain's RDAP / WHOIS record;
* any extra term the tester lists in ``_ai/anon-extra.txt`` (one per line), for a
  second domain or an internal host name the automatic set does not catch.

The map (real value <-> placeholder) is written to ``_ai/anon-map.json`` and kept
on the host at mode 0600: it is the only thing that can undo the anonymization, so
it must never travel with the anonymized prompts. Placeholders are unique tokens,
so de-anonymizing an answer is a plain placeholder -> real replacement.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

DOMAIN_PLACEHOLDER = "example-target.test"
DOC_PREFIXES = ("192.0.2", "198.51.100", "203.0.113")   # RFC 5737 documentation ranges

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class Entry:
    real: str
    placeholder: str
    kind: str          # domain | email-domain | ip-prefix | org | extra


@dataclass
class Mapping:
    entries: list[Entry] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps({"version": 1, "map": [vars(e) for e in self.entries]}, indent=2)

    @classmethod
    def from_json(cls, text: str) -> "Mapping":
        data = json.loads(text)
        return cls([Entry(**e) for e in data.get("map", [])])

    def _reals_longest_first(self) -> list[Entry]:
        return sorted(self.entries, key=lambda e: len(e.real), reverse=True)

    def apply(self, text: str) -> str:
        """Replace every real value with its placeholder (real -> anonymized)."""
        for e in self._reals_longest_first():
            if e.kind in ("domain", "email-domain"):
                # Replace the domain wherever it appears (so subdomains are caught too),
                # but not when the TLD runs straight into more letters/digits/'-'
                # (brastel.com must not match inside brastel.community).
                text = re.sub(re.escape(e.real) + r"(?![A-Za-z0-9-])", e.placeholder,
                              text, flags=re.IGNORECASE)
            elif e.kind == "ip-prefix":
                # e.real is a /24 prefix ("198.51.100"); keep the host octet.
                text = re.sub(r"\b" + re.escape(e.real) + r"\.(\d{1,3})\b",
                              e.placeholder + r".\1", text)
            else:
                text = re.sub(re.escape(e.real), e.placeholder, text, flags=re.IGNORECASE)
        return text

    def reverse(self, text: str) -> str:
        """Replace every placeholder with its real value (anonymized -> real)."""
        for e in sorted(self.entries, key=lambda e: len(e.placeholder), reverse=True):
            if e.kind == "ip-prefix":
                text = re.sub(r"\b" + re.escape(e.placeholder) + r"\.(\d{1,3})\b",
                              e.real + r".\1", text)
            else:
                text = text.replace(e.placeholder, e.real)
        return text


def _skip_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    # Leave loopback, unspecified, and the documentation ranges (already anonymous) alone.
    if ip.is_loopback or ip.is_unspecified:
        return True
    return any(ip in ipaddress.ip_network(f"{p}.0/24") for p in DOC_PREFIXES)


def build(domain: str | None, text: str, *, org_names: list[str] | None = None,
          extra: list[str] | None = None) -> Mapping:
    """Build the replacement map for a target.

    domain: the target's registrable domain (``brastel.com``); None for a bare FQDN
            with no parent domain, in which case the whole name is treated as the domain.
    text:   the combined prompt text, scanned for e-mail domains and IPv4 addresses.
    org_names / extra: known organization names and tester-supplied extra terms.
    """
    m = Mapping()
    seen_real: set[str] = set()

    def add(real: str, placeholder: str, kind: str) -> None:
        key = real.lower()
        if real and key not in seen_real:
            seen_real.add(key)
            m.entries.append(Entry(real, placeholder, kind))

    if domain:
        add(domain.lower().rstrip("."), DOMAIN_PLACEHOLDER, "domain")

    # Organization names first in the list; longest-first ordering happens at apply().
    for i, name in enumerate(org_names or []):
        name = name.strip()
        if len(name) >= 3:
            add(name, "Example Organization" if i == 0 else f"Example Organization {i + 1}", "org")

    # E-mail domains other than the target domain.
    mail_i = 0
    for md in dict.fromkeys(d.lower() for d in EMAIL_RE.findall(text)):
        if domain and (md == domain.lower() or md.endswith("." + domain.lower())):
            continue
        if md.lower() in seen_real:
            continue
        mail_i += 1
        add(md, f"mail-redacted-{mail_i}.test", "email-domain")

    # IPv4 addresses, by /24 network prefix.
    prefixes: list[str] = []
    for addr in IPV4_RE.findall(text):
        if _skip_ip(addr):
            continue
        prefix = addr.rsplit(".", 1)[0]
        if prefix not in prefixes:
            prefixes.append(prefix)
    for i, prefix in enumerate(prefixes):
        doc = DOC_PREFIXES[i] if i < len(DOC_PREFIXES) else f"192.0.{10 + i}"
        add(prefix, doc, "ip-prefix")

    for i, term in enumerate(extra or [], 1):
        term = term.strip()
        if term:
            add(term, f"REDACTED-{i}", "extra")

    return m


_SCRUB_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_SCRUB_SETCOOKIE_RE = re.compile(r"(?im)^(\s*set-cookie\s*:\s*[^=\r\n;]+=)[^;\r\n]*")
_SCRUB_COOKIE_RE = re.compile(r"(?im)^(\s*cookie\s*:\s*).+$")
_SCRUB_AUTH_RE = re.compile(r"(?im)^(\s*(?:authorization|proxy-authorization|x-api-key|api-key)\s*:\s*).+$")


def scrub_secrets(text: str) -> str:
    """Best-effort redaction of credential material from raw-text HTTP evidence
    (not structured HAR JSON): Set-Cookie / Cookie / Authorization / API-key header
    values, and the local part of e-mail addresses. Cookie *names* and attributes are
    kept; only the values are removed. Off by default in the agent bundle, because the
    cookie and token values are themselves the evidence for the session and integrity
    tests (WSTG-SESS-01/02/03, WSTG-BUSL-03)."""
    text = _SCRUB_SETCOOKIE_RE.sub(r"\1[REDACTED]", text)
    text = _SCRUB_COOKIE_RE.sub(r"\1[REDACTED]", text)
    text = _SCRUB_AUTH_RE.sub(r"\1[REDACTED]", text)
    text = _SCRUB_EMAIL_RE.sub(r"[redacted]@\1", text)
    return text


def read_extra(path: Path) -> list[str]:
    """Extra terms from _ai/anon-extra.txt (one per line; '#' comments and blanks skipped)."""
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def save_map(path: Path, m: Mapping) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(m.to_json())
    tmp.chmod(0o600)
    tmp.replace(path)


def load_map(path: Path) -> Mapping:
    return Mapping.from_json(path.read_text())


def org_names_from_evidence(rdap_json: str | None, whois_text: str | None) -> list[str]:
    """Organization / registrant names from RDAP JSON and WHOIS text, for the map."""
    names: list[str] = []

    def push(v: str | None) -> None:
        if v and (v := v.strip()) and v not in names and not v.lower().startswith("redacted"):
            names.append(v)

    if rdap_json:
        try:
            data = json.loads(rdap_json)
        except (ValueError, TypeError):
            data = None
        for ent in (data or {}).get("entities", []) if isinstance(data, dict) else []:
            vcard = (ent.get("vcardArray") or [None, []])[1]
            for item in vcard if isinstance(vcard, list) else []:
                if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "org"):
                    push(item[3] if isinstance(item[3], str) else None)
    if whois_text:
        for ln in whois_text.splitlines():
            if ":" in ln:
                key, _, val = ln.partition(":")
                if re.search(r"(registrant|org|organi[sz]ation|owner)", key, re.IGNORECASE) \
                        and not re.search(r"(id|role|url|country|state|email|phone|key)", key, re.IGNORECASE):
                    push(val)
    return names
