"""Error-handling probe (WSTG-ERRH-01 step 2) against loopback apps."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from wstg import errh


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class LeakyApp(_Base):
    """Normal for id=5; a stack trace for anything that breaks the 'int' cast."""
    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        v = q.get("id", ["5"])[0]
        try:
            int(v)
            self._send(200, "<p>item 5</p>")
        except ValueError:
            self._send(500, "Traceback (most recent call last):\n  File \"/var/www/app/views.py\", line 42")


class GenericApp(_Base):
    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        v = q.get("id", ["5"])[0]
        try:
            int(v)
            self._send(200, "<p>item</p>")
        except ValueError:
            self._send(400, "<h1>Bad Request</h1><p>Please try again.</p>")   # generic, no leak


def _katana(tmp_path, base, path):
    kat = tmp_path / "katana"
    kat.mkdir()
    (kat / "katana.txt").write_text(f"{base}{path}\n")
    return str(kat)


def test_markers_specific():
    assert errh._leaks("ORA-00933: SQL command not properly ended", "ok")
    assert errh._leaks("C:\\inetpub\\wwwroot\\app\\default.aspx", "ok")
    assert not errh._leaks("<h1>404 Not Found</h1>", "ok")
    # a marker already in the baseline is not a new leak
    assert not errh._leaks("Traceback (most recent call last)", "Traceback (most recent call last)")


def test_stack_trace_detected(tmp_path, capsys):
    srv = _serve(LeakyApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/item?id=5")
    try:
        assert errh.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "SUSPECTED-leak" in out and ("python-traceback" in out or "unix-path" in out)
        assert "[500]" in out
    finally:
        srv.shutdown()


def test_generic_errors_are_clean(tmp_path, capsys):
    srv = _serve(GenericApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/item?id=5")
    try:
        assert errh.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "=> clean" in out and "SUSPECTED-leak" not in out
    finally:
        srv.shutdown()


def test_agree_required(tmp_path, capsys):
    srv = _serve(GenericApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/item?id=5")
    try:
        assert errh.main(["--base", base + "/", "--katana", kat, "--all"]) == 2
        assert "pass --agree" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_list_sends_nothing(tmp_path, capsys):
    srv = _serve(GenericApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/item?id=5")
    try:
        assert errh.main(["--base", base + "/", "--katana", kat, "--list"]) == 0
        out = capsys.readouterr().out
        assert "/item" in out and "SUSPECTED" not in out
    finally:
        srv.shutdown()
