"""Business-logic validation probe (WSTG-BUSL-01 step 2) against loopback apps."""
from __future__ import annotations

import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from wstg import busl


FORM = ('<form action="/order" method="post">'
        '<input name="qty" type="number" min="1" max="10">'
        '<input name="email" type="email" required>'
        '<input type="submit"></form>')


def _crawl(tmp_path, html=FORM):
    d = tmp_path / "katana"
    (d / "responses").mkdir(parents=True)
    (d / "responses" / "order.html").write_text(html)
    return d


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _read(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class NoValidationApp(_Base):
    """Accepts anything (no server-side validation)."""
    def do_POST(self):
        self._read()
        self._send(200, "<h1>Order placed</h1>")


class ValidatesApp(_Base):
    """Rejects a qty outside 1..10 or a bad email."""
    def do_POST(self):
        q = self._read()
        qty = q.get("qty", ["1"])[0]
        email = q.get("email", [""])[0]
        try:
            ok = 1 <= float(qty) <= 10 and "@" in email and email != ""
        except ValueError:
            ok = False
        if ok:
            self._send(200, "<h1>Order placed</h1>")
        else:
            self._send(400, "<p>Invalid input</p>")


def test_parser_reads_constraints(tmp_path):
    forms = busl.candidates("http://x.test", _crawl(tmp_path), None)
    assert len(forms) == 1
    f = forms[0]
    assert f.method == "POST" and f.action.endswith("/order")
    assert {x.name for x in f.fields if x.constrained()} == {"qty", "email"}


def test_missing_server_validation_flagged(tmp_path, capsys):
    srv = _serve(NoValidationApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    # rewrite the form action to this server's /order
    kat = _crawl(tmp_path)
    try:
        assert busl.main(["--base", base + "/", "--katana", str(kat), "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "SUSPECTED-accepted" in out
    finally:
        srv.shutdown()


def test_server_validation_is_enforced(tmp_path, capsys):
    srv = _serve(ValidatesApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _crawl(tmp_path)
    try:
        assert busl.main(["--base", base + "/", "--katana", str(kat), "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "=> enforced" in out and "SUSPECTED-accepted" not in out
    finally:
        srv.shutdown()


def test_agree_required(tmp_path, capsys):
    srv = _serve(NoValidationApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _crawl(tmp_path)
    try:
        assert busl.main(["--base", base + "/", "--katana", str(kat), "--all"]) == 2
        assert "pass --agree" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_list_sends_nothing(tmp_path, capsys):
    kat = _crawl(tmp_path)
    assert busl.main(["--base", "http://x.test/", "--katana", str(kat), "--list"]) == 0
    out = capsys.readouterr().out
    assert "/order" in out and "constrained" in out and "SUSPECTED" not in out


def test_offsite_action_is_dropped(tmp_path):
    html = FORM.replace('action="/order"', 'action="https://evil.test/order"')
    assert busl.candidates("http://x.test", _crawl(tmp_path, html), None) == []
