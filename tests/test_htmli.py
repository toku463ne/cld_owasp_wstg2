"""HTML-injection probe (WSTG-CLNT-03 step 2-3) against loopback apps."""
from __future__ import annotations

import argparse
import html as htmllib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from wstg import htmli


# ---- unit: classify ---------------------------------------------------------------

def test_classify():
    mark = "clnt3markabc"
    h1 = f"<h1>{mark}</h1>"
    assert htmli.classify(f"<p>{h1}</p>", h1, mark) == "interpreted"
    assert htmli.classify(f"<p>&lt;h1&gt;{mark}&lt;/h1&gt;</p>", h1, mark) == "escaped"
    assert htmli.classify(f"<p>{mark}</p>", h1, mark) == "filtered"      # tags stripped
    assert htmli.classify("<p>nothing here</p>", h1, mark) == "not-reflected"


# ---- loopback apps ----------------------------------------------------------------

class ReflectApp(BaseHTTPRequestHandler):
    """Echoes the `q` parameter into the page body WITHOUT encoding (HTML injection)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        self._send(f"<html><body>Hello {q.get('q', [''])[0]}</body></html>")

    def _send(self, text):
        b = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class EscapeApp(BaseHTTPRequestHandler):
    """Echoes `q` HTML-escaped (safe)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        body = f"<html><body>Hello {htmllib.escape(q.get('q', [''])[0])}</body></html>"
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _katana(tmp_path, base, pages):
    d = tmp_path / "katana"
    (d / "responses").mkdir(parents=True)
    (d / "katana.txt").write_text("\n".join(pages))
    return d


def _args(base, katana, **kw):
    a = argparse.Namespace(base=base, katana=str(katana), har=None, list=False, all=True,
                           confirm=False, proxy=None, pause=0, stop_file=None, max=0, agree=True)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_list(tmp_path, capsys):
    srv, base = _serve(ReflectApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat, list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "GET  /search?q" in out


def test_interpreted_detected(tmp_path, capsys):
    srv, base = _serve(ReflectApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0
    assert "interpreted" in out and "SUSPECTED-html-injection" in out


def test_escaped_is_safe(tmp_path, capsys):
    srv, base = _serve(EscapeApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0
    assert "escaped" in out
    assert "SUSPECTED-html-injection" not in out


def test_confirm_uses_browser_driver(tmp_path, capsys):
    srv, base = _serve(ReflectApp)
    seen = {}

    def fake_drive(url, state, proxy, markid, timeout_ms=12000):
        seen["url"] = url
        seen["markid"] = markid
        return {"rendered": True, "error": ""}
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat, confirm=True), drive=fake_drive)
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "RENDERED" in out
    assert seen["markid"] in seen["url"]            # the confirm payload went into the URL


def test_needs_agree(tmp_path, capsys):
    srv, base = _serve(ReflectApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat, agree=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--agree" in capsys.readouterr().err


def test_all_required(tmp_path, capsys):
    srv, base = _serve(ReflectApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/search?q=hello"])
        rc = htmli.run(_args(base, kat, all=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--all" in capsys.readouterr().err
