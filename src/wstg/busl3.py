"""Integrity-check tampering probe for WSTG-BUSL-03 step 2.

WSTG-BUSL-03 asks whether the server verifies the integrity of data it let the client carry
- a signed session token, a JWT, an HMAC'd value - rather than trusting whatever comes back.
The client value this test cares about is the one with a *signature*, which the generic
parameter-forging tool (WSTG-BUSL-02, `wstg-forge`) does not touch: forge changes a plain
value, this one strips or breaks a signature and resends.

It reads the logged-in capture (har-browse), finds every request that carries a token with a
signature - a JWT or an opaque `body.signature` value - in its Authorization header, a
cookie, a query parameter, or a body parameter, and for each one it sends the request as
captured (the baseline) and then once per tampering:

  JWT            alg=none (header rewritten, signature dropped), signature stripped,
                 signature byte flipped, payload byte flipped (original signature kept)
  opaque token   signature stripped, signature byte flipped, body byte flipped (sig kept)

and compares the answers. When a tampered request is answered just like the baseline
(same success status), the signature was not enforced - the WSTG-BUSL-03 failure; when the
server answers it with an error (401/403/400...), integrity is checked. The per-WSTG judge
(step 3) decides, reading this together with the server-side logs (integrity-server-logs).

Resending an authenticated request can change state (mutating), so the send path needs
--agree and it is kept out of the read-only recon run. Like the other helpers it is a
Python HTTP client: it reuses the request's own captured session (cookie + Authorization)
and contacts only the host of --base. The web Tools tab checks the scope record first.

    wstg-busl3 --base URL [--har DIR] (--list | --request N ... | --all)
               [--agree] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
import time
from dataclasses import dataclass, field as dfield
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from . import entrypoints as ep
from . import har as harmod
from . import forge as fmod

MAX_REQUESTS = 60
MAX_TOKENS_PER_REQUEST = 6

# Parameter / cookie names that often carry a signed value; an opaque (non-JWT) two-part
# token is only treated as signed when it sits under one of these, to avoid false positives
# on ordinary dotted values (file names, versions, host names).
SIGNED_NAME_HINTS = ("token", "jwt", "auth", "session", "sess", "sig", "sign", "signature",
                     "mac", "hmac", "csrf", "xsrf", "state", "data", "payload", "assertion",
                     "cookie", "id_token", "access_token", "remember")


# ---- base64url ---------------------------------------------------------------------

def _b64url_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _is_b64url(seg: str) -> bool:
    return bool(seg) and all(c.isalnum() or c in "-_" for c in seg)


# ---- token detection ---------------------------------------------------------------

@dataclass
class Token:
    loc: str          # "auth" | "cookie" | "query" | "body"
    name: str         # header name ("Authorization"), cookie name, or parameter name
    value: str        # the token itself (for auth, without the "Bearer " scheme)
    kind: str         # "jwt" | "signed"
    scheme: str = ""  # auth only: the scheme word kept in front (e.g. "Bearer")

    @property
    def where(self) -> str:
        return f"{self.loc}:{self.name}"


def jwt_parts(value: str) -> tuple[str, str, str] | None:
    """(header, payload, signature) when value is a JWT: three base64url segments whose
    header decodes to a JSON object with an "alg" field."""
    parts = value.split(".")
    if len(parts) != 3:
        return None
    h, p, s = parts
    if not (_is_b64url(h) and _is_b64url(p)):
        return None
    try:
        hdr = json.loads(_b64url_decode(h))
    except (ValueError, binascii.Error):
        return None
    if isinstance(hdr, dict) and "alg" in hdr:
        return h, p, s
    return None


def _opaque_signed(value: str) -> tuple[str, str, str] | None:
    """(body, separator, signature) when value looks like an opaque signed token: a body,
    one of . : ~ |, then a >=16-char base64/hex-looking trailing signature, and only one
    such split. Not a JWT (checked by the caller)."""
    for sep in (".", ":", "~", "|"):
        i = value.rfind(sep)
        if i <= 0:
            continue
        body, sig = value[:i], value[i + 1:]
        if len(sig) >= 16 and all(c.isalnum() or c in "-_+/=" for c in sig) and body:
            return body, sep, sig
    return None


def detect(name: str, value: str, loc: str) -> str | None:
    """"jwt", "signed", or None for a single value."""
    if not value or len(value) < 16:
        return None
    if jwt_parts(value):
        return "jwt"
    low = name.lower()
    if any(h in low for h in SIGNED_NAME_HINTS) and _opaque_signed(value):
        return "signed"
    return None


def _cookie_pairs(cookie: str) -> list[tuple[str, str]]:
    out = []
    for part in cookie.split(";"):
        n, sep, v = part.strip().partition("=")
        if n and sep:
            out.append((n, v))
    return out


# ---- request model -----------------------------------------------------------------

@dataclass
class Req:
    method: str
    url: str
    role: str = ""
    cookie: str = ""
    auth: str = ""        # full Authorization header value, as captured
    content_type: str = ""
    query: list = dfield(default_factory=list)       # [(name, value)]
    body_params: list = dfield(default_factory=list)  # [(name, value)]
    body_text: str = ""
    is_json: bool = False
    tokens: list = dfield(default_factory=list)       # [Token]

    @property
    def template(self) -> str:
        return harmod._template(urlsplit(self.url).path) or "/"


def _tokens_of(auth: str, cookie: str, query: list, body_params: list) -> list[Token]:
    tokens: list[Token] = []
    if auth:
        scheme, _, rest = auth.partition(" ")
        val = rest.strip() if rest else auth
        sc = scheme if rest else ""
        k = detect("Authorization", val, "auth")
        if k:
            tokens.append(Token("auth", "Authorization", val, k, sc))
    for n, v in _cookie_pairs(cookie):
        k = detect(n, v, "cookie")
        if k:
            tokens.append(Token("cookie", n, v, k))
    for n, v in query:
        k = detect(n, v, "query")
        if k:
            tokens.append(Token("query", n, v, k))
    for n, v in body_params:
        k = detect(n, v, "body")
        if k:
            tokens.append(Token("body", n, v, k))
    return tokens[:MAX_TOKENS_PER_REQUEST]


def gather_requests(base: str, har: Path | None) -> list[Req]:
    """Requests from the browsing HARs that carry at least one signed token, deduplicated
    by method, path template, and the set of token locations."""
    host = (urlsplit(base).hostname or "").lower()
    out: list[Req] = []
    seen = set()
    for f in ep._files(har):
        if f.suffix.lower() != ".har":
            continue
        role = harmod._role(f.name)
        for e in harmod._load(f) or []:
            req = e.get("request") or {}
            method = str(req.get("method", "")).upper()
            url = str(req.get("url", ""))
            up = urlsplit(url)
            if (up.hostname or "").lower() != host or harmod._STATIC_RE.search(up.path):
                continue
            hdr = fmod._headers(req)
            ct = hdr.get("content-type", "") or (req.get("postData") or {}).get("mimeType", "")
            query = parse_qsl(up.query, keep_blank_values=True)
            body_params, body_text, is_json = fmod._body(req, ct)
            tokens = _tokens_of(hdr.get("authorization", ""), hdr.get("cookie", ""), query, body_params)
            if not tokens:
                continue
            key = (method, harmod._template(up.path), tuple(sorted(t.where for t in tokens)))
            if key in seen:
                continue
            seen.add(key)
            out.append(Req(method, url, role, hdr.get("cookie", ""), hdr.get("authorization", ""),
                           ct.split(";")[0].strip(), query, body_params, body_text, is_json, tokens))
            if len(out) >= MAX_REQUESTS:
                return out
    return out


# ---- tampering ---------------------------------------------------------------------

def _flip(seg: str, i: int = -1) -> str:
    """Change one base64url char of seg so the decoded bytes differ but it stays valid
    base64url."""
    if not seg:
        return "AA"
    i %= len(seg)
    c = seg[i]
    rep = "B" if c != "B" else "C"
    return seg[:i] + rep + seg[i + 1:]


def mutations(tok: Token) -> list[tuple[str, str]]:
    """(label, new token value) tamperings for a token. The new value replaces tok.value
    at its location."""
    out: list[tuple[str, str]] = []
    if tok.kind == "jwt":
        h, p, s = jwt_parts(tok.value)  # type: ignore[misc]
        try:
            hdr = json.loads(_b64url_decode(h))
        except (ValueError, binascii.Error):
            hdr = {"alg": "HS256"}
        none_hdr = dict(hdr)
        none_hdr["alg"] = "none"
        h_none = _b64url_encode(json.dumps(none_hdr, separators=(",", ":")).encode())
        out.append(("alg=none, signature dropped", f"{h_none}.{p}."))
        out.append(("signature stripped", f"{h}.{p}."))
        if s:
            out.append(("signature byte flipped", f"{h}.{p}.{_flip(s)}"))
        out.append(("payload byte flipped (orig signature)", f"{h}.{_flip(p)}.{s}"))
    else:
        body, sep, sig = _opaque_signed(tok.value)  # type: ignore[misc]
        out.append(("signature stripped", body))
        out.append(("signature byte flipped", f"{body}{sep}{_flip(sig)}"))
        out.append(("body byte flipped (orig signature)", f"{_flip(body)}{sep}{sig}"))
    return out


def _replace_cookie(cookie: str, name: str, newval: str) -> str:
    out = []
    for part in cookie.split(";"):
        n, sep, v = part.strip().partition("=")
        if n == name and sep:
            out.append(f"{n}={newval}")
        elif part.strip():
            out.append(part.strip())
    return "; ".join(out)


def _send(req: Req, *, query: list, body_params: list, cookie: str, auth: str) -> ep.Answer:
    sp = urlsplit(req.url)
    url = f"{sp.scheme}://{sp.netloc}{sp.path}"
    if query:
        url += "?" + urlencode(query, quote_via=quote)
    extra: dict[str, str] = {}
    if auth:
        extra["Authorization"] = auth
    data = None
    if req.is_json:
        data = json.dumps(dict(body_params)).encode()
        extra["Content-Type"] = "application/json"
    elif body_params:
        data = urlencode(body_params, quote_via=quote).encode()
        extra["Content-Type"] = "application/x-www-form-urlencoded"
    elif req.body_text:
        data = req.body_text.encode()
        if req.content_type:
            extra["Content-Type"] = req.content_type
    return ep.fetch(url, cookie=cookie, extra_headers=extra or None, data=data, method=req.method)


def baseline(req: Req) -> ep.Answer:
    return _send(req, query=req.query, body_params=req.body_params, cookie=req.cookie, auth=req.auth)


def send_tampered(req: Req, tok: Token, newval: str) -> ep.Answer:
    query, body_params = list(req.query), list(req.body_params)
    cookie, auth = req.cookie, req.auth
    if tok.loc == "auth":
        auth = (tok.scheme + " " + newval) if tok.scheme else newval
    elif tok.loc == "cookie":
        cookie = _replace_cookie(req.cookie, tok.name, newval)
    elif tok.loc == "query":
        query = [(n, newval if n == tok.name else v) for n, v in query]
    elif tok.loc == "body":
        body_params = [(n, newval if n == tok.name else v) for n, v in body_params]
    return _send(req, query=query, body_params=body_params, cookie=cookie, auth=auth)


def classify(base: ep.Answer, ans: ep.Answer) -> str:
    """How the server treated a tampered request compared with the untampered baseline."""
    if base.status is None or ans.status is None:
        return "inconclusive"
    if base.status >= 400:
        return "inconclusive"          # the baseline itself failed; cannot read the server
    if ans.status >= 400:
        return "rejected"              # integrity enforced
    if ans.status == base.status:
        return "SUSPECTED-accepted"    # tamper answered like the baseline: signature not enforced
    return "changed"                   # both < 400 but different (e.g. a different redirect)


# ---- run ---------------------------------------------------------------------------

def _list(reqs: list[Req]) -> int:
    print(f"# {len(reqs)} request(s) carrying a signed token, from the capture (no request sent). "
          "Probe with --request N (repeatable) or --all, plus --agree.")
    for i, r in enumerate(reqs, 1):
        toks = ", ".join(f"{t.where}[{t.kind}]" for t in r.tokens)
        print(f"{i}\t{r.method} {r.template}\t{toks}\trole={r.role or 'anonymous'}")
    if not reqs:
        print("\n(no request with a JWT or signed token in har-browse: collect a logged-in capture first)")
    return 0


def run(args) -> int:
    base = args.base.rstrip("/")
    har = Path(args.har) if args.har else None
    reqs = gather_requests(base, har)

    if args.list:
        return _list(reqs)

    chosen = list(range(1, len(reqs) + 1)) if args.all else sorted(set(args.request))
    if args.all and not chosen:
        print("\n# nothing to probe: no candidate found in the crawl/HAR (see --list).", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    bad = [n for n in chosen if not 1 <= n <= len(reqs)]
    if bad:
        print(f"--request {bad[0]} is out of range 1..{len(reqs)} (run --list)", file=sys.stderr)
        return 2
    if args.max:
        chosen = chosen[: args.max]
    if not args.agree:
        print("resending an authenticated request may change the target; pass --agree to confirm the owner agreed",
              file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None
    print(f"# integrity probe: {len(chosen)} request(s), baseline then one tampered send per signature; "
          "Python HTTP client, only this host"
          + (f"; ~{args.pause}s between requests" if args.pause else "") + ".")
    answered = 0
    for pos, n in enumerate(chosen, 1):
        if stop and stop.is_file():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} request(s) done.", flush=True)
            break
        r = reqs[n - 1]
        print(f"\n[{pos}/{len(chosen)}] #{n} {r.method} {r.template}  (role {r.role or 'anonymous'})", flush=True)
        base_ans = baseline(r)
        print(f"  baseline       : {base_ans.short()}", flush=True)
        if base_ans.status is None:
            print("  (no answer; skipping its tamperings)", flush=True)
            continue
        if base_ans.status >= 400:
            print(f"  (baseline is {base_ans.status}; the captured session may be stale - "
                  "re-capture, then the tamperings can be read)", flush=True)
        answered += 1
        for tok in r.tokens:
            print(f"  token {tok.where} [{tok.kind}]:", flush=True)
            for label, newval in mutations(tok):
                if stop and stop.is_file():
                    break
                if args.pause:
                    time.sleep(args.pause)
                ans = send_tampered(r, tok, newval)
                if ans.status is None:
                    note = f"no answer ({ans.error})"
                else:
                    dlen = ans.size - base_ans.size
                    note = (classify(base_ans, ans) + f" [{ans.status}"
                            + (f", {'+' if dlen >= 0 else ''}{dlen} bytes vs baseline]" if dlen else ", same length]"))
                print(f"    {label:<40}: {note}", flush=True)
    if not answered:
        print("\nno baseline got an answer; check the scope and the capture.", file=sys.stderr)
        return 4
    print("\n# Read these with the judge (step 3) and the server-side logs (integrity-server-logs): a tamper answered "
          "SUSPECTED-accepted means the signature was not enforced (fail); a rejected one means integrity is checked. "
          "Record it in integrity-check-tests.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-busl3", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--har", help="har-browse evidence version folder")
    ap.add_argument("--list", action="store_true", help="list requests carrying a signed token, send nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based request to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every candidate request")
    ap.add_argument("--max", type=int, default=0, help="probe at most this many requests")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true",
                    help="confirm the owner agreed (resending an authenticated request may change the target)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
