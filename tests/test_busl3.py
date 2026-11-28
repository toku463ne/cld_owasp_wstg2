"""WSTG-BUSL-03 step 2: integrity-check tampering probe (busl3.py).

Unit tests for the token detection / mutation / classification, and end-to-end runs against
loopback apps that either verify a JWT signature (rejects every tamper) or trust any token
(accepts every tamper).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from wstg import busl3
from wstg.entrypoints import Answer


SECRET = b"s3cret-signing-key"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_jwt(payload: dict, secret: bytes = SECRET, alg: str = "HS256") -> str:
    h = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    p = _b64(json.dumps(payload).encode())
    sig = _b64(hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


# ---- unit: detection / mutation / classification ----------------------------------

def test_detect_jwt_and_opaque():
    jwt = make_jwt({"uid": 1})
    assert busl3.detect("Authorization", jwt, "auth") == "jwt"
    # opaque signed only under a suggestive name
    opaque = "user42." + "a" * 32
    assert busl3.detect("session", opaque, "cookie") == "signed"
    assert busl3.detect("page", opaque, "query") is None          # name has no hint
    assert busl3.detect("x", "short", "query") is None            # too short
    assert busl3.detect("filename", "archive.tar.gz", "query") is None  # dotted, but no long sig / hint


def test_jwt_mutations_change_the_token_but_keep_shape():
    jwt = make_jwt({"uid": 1})
    tok = busl3.Token("auth", "Authorization", jwt, "jwt", "Bearer")
    labels = {lab: val for lab, val in busl3.mutations(tok)}
    assert "alg=none, signature dropped" in labels
    assert "signature stripped" in labels
    # alg=none: header decodes to alg "none", signature empty
    h = labels["alg=none, signature dropped"].split(".")[0]
    assert json.loads(busl3._b64url_decode(h))["alg"] == "none"
    assert labels["alg=none, signature dropped"].endswith(".")
    assert labels["signature stripped"].endswith(".")
    # every mutation differs from the original
    assert all(v != jwt for v in labels.values())


def test_classify():
    ok = Answer(200, size=100)
    assert busl3.classify(ok, Answer(200, size=100)) == "SUSPECTED-accepted"
    assert busl3.classify(ok, Answer(401, size=20)) == "rejected"
    assert busl3.classify(ok, Answer(302, size=0)) == "changed"
    assert busl3.classify(ok, Answer(None)) == "inconclusive"
    assert busl3.classify(Answer(401), Answer(200)) == "inconclusive"   # baseline itself failed


# ---- loopback apps ----------------------------------------------------------------

class VerifyApp(BaseHTTPRequestHandler):
    """Accepts a request only when the Bearer JWT has alg=HS256 and a valid signature."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.lower().startswith("bearer ") else ""
        ok = False
        try:
            h, p, s = token.split(".")
            alg = json.loads(busl3._b64url_decode(h)).get("alg")
            want = busl3._b64url_encode(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
            ok = alg == "HS256" and s == want
        except Exception:
            ok = False
        body = b"ok" if ok else b"invalid token"
        self._send(200 if ok else 401, body)

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TrustApp(BaseHTTPRequestHandler):
    """Accepts any request that carries a token (never verifies it)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        has = bool(self.headers.get("Authorization") or self.headers.get("Cookie"))
        body = b"welcome" if has else b"no token"
        self.send_response(200 if has else 401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def serve():
    srvs = []

    def start(handler):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        srvs.append(srv)
        return f"http://127.0.0.1:{srv.server_port}"
    yield start
    for s in srvs:
        s.shutdown()


def _har(tmp_path, entries):
    d = tmp_path / "har-browse" / "items"
    d.mkdir(parents=True)
    (d / "001-user-20260101.har").write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
    return tmp_path / "har-browse"


def _get(base, path, *, auth="", cookie=""):
    headers = []
    if auth:
        headers.append({"name": "Authorization", "value": auth})
    if cookie:
        headers.append({"name": "Cookie", "value": cookie})
    return {"request": {"method": "GET", "url": base + path, "headers": headers}, "response": {"headers": []}}


# ---- end to end -------------------------------------------------------------------

def test_list_finds_signed_tokens_only(tmp_path, serve, capsys):
    base = serve(TrustApp)
    jwt = make_jwt({"uid": 1})
    har = _har(tmp_path, [
        _get(base, "/api/me", auth="Bearer " + jwt),
        _get(base, "/api/public"),                       # no token -> dropped
        _get(base, "/style.css", auth="Bearer " + jwt),  # static -> dropped
    ])
    rc = busl3.main(["--base", base + "/", "--har", str(har), "--list"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "GET /api/me" in out and "auth:Authorization[jwt]" in out
    assert "/api/public" not in out and "/style.css" not in out


def test_verifying_server_rejects_every_tamper(tmp_path, serve, capsys):
    base = serve(VerifyApp)
    jwt = make_jwt({"uid": 1})
    har = _har(tmp_path, [_get(base, "/api/me", auth="Bearer " + jwt)])
    rc = busl3.main(["--base", base + "/", "--har", str(har), "--all", "--agree"])
    out = capsys.readouterr().out
    results = out.split("# Read these with the judge")[0]   # drop the trailing explainer
    assert rc == 0
    assert "baseline       : 200" in results
    assert "SUSPECTED-accepted" not in results
    assert results.count("rejected") >= 4                    # all four JWT tamperings rejected


def test_trusting_server_flags_accepted(tmp_path, serve, capsys):
    base = serve(TrustApp)
    jwt = make_jwt({"uid": 1})
    har = _har(tmp_path, [_get(base, "/api/me", auth="Bearer " + jwt)])
    rc = busl3.main(["--base", base + "/", "--har", str(har), "--all", "--agree"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SUSPECTED-accepted" in out
    assert "alg=none" in out


def test_opaque_cookie_token_tampered(tmp_path, serve, capsys):
    base = serve(TrustApp)
    opaque = "user42." + "a" * 40
    har = _har(tmp_path, [_get(base, "/dashboard", cookie="session=" + opaque)])
    rc = busl3.main(["--base", base + "/", "--har", str(har), "--list"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "cookie:session[signed]" in out


def test_send_needs_agree(tmp_path, serve, capsys):
    base = serve(TrustApp)
    jwt = make_jwt({"uid": 1})
    har = _har(tmp_path, [_get(base, "/api/me", auth="Bearer " + jwt)])
    rc = busl3.main(["--base", base + "/", "--har", str(har), "--all"])
    assert rc == 2
    assert "--agree" in capsys.readouterr().err
