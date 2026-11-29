"""CSS-injection probe (WSTG-CLNT-05 step 2) against loopback apps."""
from __future__ import annotations

import argparse
import html as htmllib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from wstg import cssi


# ---- unit: style_context and classify ---------------------------------------------

def test_style_context():
    body = '<a style="color:HERE">x</a> <style>p{color:HERE2}</style> <b>HERE3</b>'
    assert cssi.style_context(body, body.index("HERE")) == "style-attr"
    assert cssi.style_context(body, body.index("HERE2")) == "style-block"
    assert cssi.style_context(body, body.index("HERE3")) == ""


def test_classify():
    mark = "cssmarkabc"
    _, _, need_attr = cssi.payloads(mark)[0]     # url(//cssmark.test/MARK)
    _, _, need_block = cssi.payloads(mark)[1]    # }#MARKx{
    assert cssi.classify(f'<a style="color:red;background:{need_attr}">x</a>', need_attr, mark) == "injected"
    assert cssi.classify(f"<style>p{{}}{need_block}color:red}}</style>", need_block, mark) == "injected"
    # reflected into a style attribute but the marker's CSS chars ( ) were neutralised,
    # so the raw url(...) needle no longer survives (html-escaping alone would NOT do this)
    enc = f"red;background:url&#40;//cssmark.test/{mark}&#41;"
    assert cssi.classify(f'<a style="color:{enc}">x</a>', need_attr, mark) == "escaped"
    # reflected but not in a style context -> HTML injection, not CSS
    assert cssi.classify(f"<p>{need_attr}</p>", need_attr, mark) == "not-in-style"
    assert cssi.classify("<p>nothing</p>", need_attr, mark) == "not-reflected"


# ---- loopback apps ----------------------------------------------------------------

class StyleAttrApp(BaseHTTPRequestHandler):
    """Reflects `c` into a style attribute un-encoded (CSS injection)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        c = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("c", [""])[0]
        self._send(f'<html><body><div style="color:{c}">hi</div></body></html>')

    def _send(self, text):
        b = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class SafeApp(BaseHTTPRequestHandler):
    """Reflects `c` into a style attribute but strips the CSS-structural chars (safe). Plain
    HTML-escaping would NOT be safe here: `;`/`(`/`)` are not HTML-special."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        c = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("c", [""])[0]
        safe = htmllib.escape(c).translate({ord(x): None for x in "(){};"})
        body = f'<html><body><div style="color:{safe}">hi</div></body></html>'
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class HtmlBodyApp(BaseHTTPRequestHandler):
    """Reflects `c` into the HTML body (not a style context)."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        c = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get("c", [""])[0]
        body = f"<html><body><p>{c}</p></body></html>"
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
                           pause=0, stop_file=None, agree=True)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_list(tmp_path, capsys):
    srv, base = _serve(StyleAttrApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat, list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "GET  /p?c" in out


def test_injected_detected(tmp_path, capsys):
    srv, base = _serve(StyleAttrApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "injected" in out and "SUSPECTED-css-injection" in out


def test_escaped_is_safe(tmp_path, capsys):
    srv, base = _serve(SafeApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "escaped" in out and "SUSPECTED-css-injection" not in out


def test_html_body_is_not_css(tmp_path, capsys):
    srv, base = _serve(HtmlBodyApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "not-in-style" in out and "SUSPECTED-css-injection" not in out


def test_needs_agree(tmp_path, capsys):
    srv, base = _serve(StyleAttrApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat, agree=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--agree" in capsys.readouterr().err


def test_all_required(tmp_path, capsys):
    srv, base = _serve(StyleAttrApp)
    try:
        kat = _katana(tmp_path, base, [f"{base}/p?c=red"])
        rc = cssi.run(_args(base, kat, all=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--all" in capsys.readouterr().err
