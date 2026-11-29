"""CORS probe (WSTG-CLNT-07 step 2) against loopback apps."""
from __future__ import annotations

import argparse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from wstg import cors


class _Ans:
    def __init__(self, headers):
        self.headers = headers
        self.status = 200


def test_classify():
    arb = "https://corsabc.example"
    assert cors.classify(_Ans([("Access-Control-Allow-Origin", arb),
                               ("Access-Control-Allow-Credentials", "true")]), arb) == "reflects-origin+creds"
    assert cors.classify(_Ans([("Access-Control-Allow-Origin", arb)]), arb) == "reflects-origin"
    assert cors.classify(_Ans([("Access-Control-Allow-Origin", "null"),
                               ("Access-Control-Allow-Credentials", "true")]), "null") == "null+creds"
    assert cors.classify(_Ans([("Access-Control-Allow-Origin", "*")]), arb) == "wildcard"
    assert cors.classify(_Ans([("Access-Control-Allow-Origin", "https://trusted.example")]), arb) == "ok"
    assert cors.classify(_Ans([]), arb) == "ok"


class ReflectCredApp(BaseHTTPRequestHandler):
    """Reflects any Origin and sets credentials: true (dangerous)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class SafeApp(BaseHTTPRequestHandler):
    """Only allows one fixed trusted origin."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "https://trusted.example")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _katana(tmp_path, base, *paths):
    d = tmp_path / "katana"
    (d / "responses").mkdir(parents=True)
    (d / "katana.txt").write_text("\n".join(f"{base}{p}" for p in paths))
    return str(d)


def _args(base, katana, **kw):
    a = argparse.Namespace(base=base, katana=katana, har=None, list=False, all=True,
                           max=30, pause=0, stop_file=None)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_danger_detected(tmp_path, capsys):
    srv, base = _serve(ReflectCredApp)
    try:
        rc = cors.run(_args(base, _katana(tmp_path, base, "/api")))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "reflects-origin+creds" in out and "SUSPECTED-cors" in out and "DANGER" in out


def test_safe_app(tmp_path, capsys):
    srv, base = _serve(SafeApp)
    try:
        rc = cors.run(_args(base, _katana(tmp_path, base, "/api")))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-cors" not in out


def test_list(tmp_path, capsys):
    srv, base = _serve(SafeApp)
    try:
        rc = cors.run(_args(base, _katana(tmp_path, base, "/api", "/data.json"), list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "/api" in out and "SUSPECTED" not in out


def test_all_required(tmp_path, capsys):
    srv, base = _serve(SafeApp)
    try:
        rc = cors.run(_args(base, _katana(tmp_path, base, "/api"), all=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--all" in capsys.readouterr().err
