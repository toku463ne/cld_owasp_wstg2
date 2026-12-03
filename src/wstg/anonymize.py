"""Anonymize AI prompts so they can be judged by a cloud AI without leaking the
target's identity, then de-anonymize the answers before importing them.

The raw prompts under ``_ai/prompts/`` are never changed. A separate step builds a
replacement map from values that are known for the target and rewrites a copy of
each prompt:

* the registrable domain of the target (``example.com``), which also anonymizes
  every host under it (``www.example.com`` -> ``www.example-target.test``);
* the domain part of every e-mail address in the prompt text;
* every public IPv4 address, by network prefix (host octet kept, so the AI can
  still tell two addresses on one network apart), also where it is written with
  hyphens (a cloud reverse-DNS name); four dotted numbers that are a version in their
  context (``Chrome/131.0.0.0``, ``plugin-1.4.3.1.js``) are not taken for an address;
* the organization name read from the domain's RDAP / WHOIS record;
* every public IPv6 address, one placeholder per address;
* optionally (``brand=True``, used by the anonymized evidence bundle) the first label
  of the domain as a bare word, so the brand name is also replaced where it appears
  without the TLD (page titles, bucket names, cookie names);
* any extra term the tester lists in ``_ai/anon-extra.txt`` (one per line), for a
  second domain or an internal host name the automatic set does not catch.

The map (real value <-> placeholder) is written to ``_ai/anon-map.json`` and kept
on the host at mode 0600: it is the only thing that can undo the anonymization, so
it must never travel with the anonymized prompts. Placeholders are unique tokens,
so de-anonymizing an answer is a plain placeholder -> real replacement.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

DOMAIN_PLACEHOLDER = "example-target.test"
DOC_PREFIXES = ("192.0.2", "198.51.100", "203.0.113")   # RFC 5737 documentation ranges

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Four dotted numbers that are a version, not an address: a product token (Chrome/131.0.0.0),
# a number glued into a file name (plugin-1.4.3.1-min.js), or one announced as a version.
_VERSION_BEFORE_RE = re.compile(r"(?i)(?:[a-z]/|[a-z0-9][-_]|\b(?:version|ver|rev|build|release|v)[\s.=:\"']*)$")
_VERSION_AFTER_RE = re.compile(r"[-_.][A-Za-z]")
# A PEM block holds the target's names inside base64 DER, where no text replacement reaches.
_PEM_RE = re.compile(r"(-----BEGIN ([A-Z0-9 ]+)-----).*?(-----END \2-----)", re.S)
_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
# Candidates only; ipaddress decides (a time "12:34:56" or a MAC address is not valid).
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
IPV6_DOC = ipaddress.ip_network("2001:db8::/32")
BRAND_PLACEHOLDER = "exampleorg"
BRAND_MIN_LEN = 4


@dataclass
class Entry:
    real: str
    placeholder: str
    kind: str          # domain | email-domain | ip-prefix | ipv6 | org | brand | extra | path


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
        # Each hit first becomes a private-use token and the tokens become placeholders at
        # the end, so a later entry can never rewrite an earlier entry's placeholder (the
        # brand label "example" inside "example-target.test").
        order = self._reals_longest_first()
        tokens = [f"\ue000{chr(0xE100 + i)}\ue001" for i in range(len(order))]
        for e, tok in zip(order, tokens):
            if e.kind in ("domain", "email-domain"):
                # Replace the domain wherever it appears (so subdomains are caught too),
                # but not when the TLD runs straight into more letters/digits/'-'
                # (example.com must not match inside example.community).
                text = re.sub(re.escape(e.real) + r"(?![A-Za-z0-9-])", tok, text, flags=re.IGNORECASE)
            elif e.kind == "ip-prefix":
                # e.real is a /24 prefix ("198.51.100"); keep the host octet.
                text = re.sub(r"\b" + re.escape(e.real) + r"\.(\d{1,3})\b", tok + r".\1", text)
                # The same address written with hyphens, as in a cloud reverse-DNS name
                # (ec2-198-51-100-7.compute.example): replaced in place, hyphens kept.
                text = re.sub(r"(?<!\d)" + re.escape(e.real.replace(".", "-")) + r"-(\d{1,3})(?!\d)",
                              e.placeholder.replace(".", "-") + r"-\1", text)
            elif e.kind == "ipv6":
                text = re.sub(r"(?<![\w:])" + re.escape(e.real) + r"(?![\w:])", tok,
                              text, flags=re.IGNORECASE)
            else:
                text = re.sub(re.escape(e.real), tok, text, flags=re.IGNORECASE)
        for e, tok in zip(order, tokens):
            text = text.replace(tok, e.placeholder)
        return text

    def apply_deep(self, text: str) -> str:
        """apply() for evidence files: first empties PEM blocks (a certificate carries the
        target's names inside base64 DER) and rewrites base64 values that decode to text
        holding a real value (for example the origin a CAPTCHA widget puts in its URL)."""
        text = _PEM_RE.sub(lambda m: f"{m.group(1)} [removed by anonymization] {m.group(3)}", text)
        if "_quick" not in self.__dict__:
            reals = [re.escape(e.real) for e in self.entries if len(e.real) >= 4 and e.kind != "ip-prefix"]
            self.__dict__["_quick"] = re.compile("|".join(reals), re.I) if reals else None
        quick = self.__dict__["_quick"]

        def encoded(m: re.Match) -> str:
            tok = m.group(0)
            urlsafe = "-" in tok or "_" in tok
            body = tok.rstrip("=")
            try:
                raw = base64.b64decode(body + "=" * (-len(body) % 4),
                                       altchars=b"-_" if urlsafe else None, validate=True)
                plain = raw.decode("utf-8")
            except (binascii.Error, ValueError):
                return tok
            if not quick.search(plain) or sum(c.isprintable() or c in "\r\n\t" for c in plain) < len(plain) * 0.9:
                return tok
            out = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(self.apply(plain).encode()).decode()
            return out if tok.endswith("=") else out.rstrip("=")

        if quick is not None:
            text = _B64_RE.sub(encoded, text)
        return self.apply(text)

    def reverse(self, text: str) -> str:
        """Replace every placeholder with its real value (anonymized -> real)."""
        for e in sorted(self.entries, key=lambda e: len(e.placeholder), reverse=True):
            if e.kind == "ip-prefix":
                text = re.sub(r"\b" + re.escape(e.placeholder) + r"\.(\d{1,3})\b",
                              e.real + r".\1", text)
                text = re.sub(r"(?<!\d)" + re.escape(e.placeholder.replace(".", "-")) + r"-(\d{1,3})(?!\d)",
                              e.real.replace(".", "-") + r"-\1", text)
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


def _ipv4_addresses(text: str) -> list[str]:
    """Public IPv4 addresses in the text, as written. Four dotted numbers that are clearly a
    version in their context are left out, so a component version is not rewritten."""
    out = []
    for m in IPV4_RE.finditer(text):
        if _skip_ip(m.group(0)):
            continue
        if _VERSION_BEFORE_RE.search(text[max(0, m.start() - 12):m.start()]) \
                or _VERSION_AFTER_RE.match(text, m.end()):
            continue
        out.append(m.group(0))
    return out


def _ipv6_addresses(text: str) -> list[str]:
    """Public IPv6 addresses in the text, as written, in first-seen order."""
    out: list[str] = []
    for cand in IPV6_RE.findall(text):
        try:
            ip = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or ip in IPV6_DOC:
            continue
        if cand.lower() not in out:
            out.append(cand.lower())
    return out


def scan(text: str) -> str:
    """Only the values build() looks for in free text (e-mail addresses, IPv4 and IPv6
    addresses), one per line. Lets a caller scan many large files and hand build() a
    small digest instead of the files themselves."""
    found = [m.group(0) for m in EMAIL_RE.finditer(text)]
    found += _ipv4_addresses(text)
    found += _ipv6_addresses(text)
    return "\n".join(dict.fromkeys(found))


def build(domain: str | None, text: str, *, org_names: list[str] | None = None,
          extra: list[str] | None = None, brand: bool = False) -> Mapping:
    """Build the replacement map for a target.

    domain: the target's registrable domain (``example.com``); None for a bare FQDN
            with no parent domain, in which case the whole name is treated as the domain.
    text:   the combined prompt text, scanned for e-mail domains and IPv4 addresses.
    org_names / extra: known organization names and tester-supplied extra terms.
    brand:  also replace the first label of the domain as a bare word (``example``),
            when it is at least BRAND_MIN_LEN characters long.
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
    for addr in _ipv4_addresses(text):
        prefix = addr.rsplit(".", 1)[0]
        if prefix not in prefixes:
            prefixes.append(prefix)
    for i, prefix in enumerate(prefixes):
        doc = DOC_PREFIXES[i] if i < len(DOC_PREFIXES) else f"192.0.{10 + i}"
        add(prefix, doc, "ip-prefix")

    for i, addr in enumerate(_ipv6_addresses(text), 1):
        add(addr, f"2001:db8::{i:x}", "ipv6")

    if brand and domain:
        label = domain.lower().split(".", 1)[0]
        if len(label) >= BRAND_MIN_LEN:
            add(label, BRAND_PLACEHOLDER, "brand")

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
