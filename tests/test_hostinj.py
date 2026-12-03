"""Host header injection probe (WSTG-INPV-17 step 2) against loopback apps."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from wstg import hostinj


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body="ok", extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for n, v in (extra or []):
            self.send_header(n, v)
        self.end_headers()
        self.wfile.write(b)


def _one(base, extra=None):
    # probe only "/" (candidate #1) to keep it quick
    return hostinj.main(["--base", base + "/", "--request", "1", "--agree", *(extra or [])])


def test_variants_keep_a_real_host():
    vs = hostinj._variants("www.example.com", "mark.example", "/reset")
    labels = [l for l, *_ in vs]
    assert "x-forwarded-host" in labels and "duplicate-host" in labels and "absolute-uri" in labels


def test_all_variants_failing_to_connect_is_not_a_clean_pass(monkeypatch):
    # every forged request times out: the path must not read as "clean" (a pass to the judge).
    monkeypatch.setattr(hostinj, "send",
                        lambda *a, **k: hostinj.Answer(None, error="timed out"))
    f = hostinj.probe_path("h.test", 443, True, "/", "mark.example", 0, lambda: False)
    assert f.verdict == "info" and "no variant answered" in f.detail


def test_a_reachable_path_with_no_reflection_is_clean(monkeypatch):
    monkeypatch.setattr(hostinj, "send",
                        lambda *a, **k: hostinj.Answer(200, [], "nothing forged here"))
    f = hostinj.probe_path("h.test", 443, True, "/", "mark.example", 0, lambda: False)
    assert f.verdict == "clean"


def test_reflection_in_location_detected(capsys):
    class App(_Base):
        def do_GET(self):
            xfh = self.headers.get("X-Forwarded-Host")
            if xfh:
                self._send(302, "", extra=[("Location", f"http://{xfh}/next")])
            else:
                self._send(200)
    srv = _serve(App)
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert _one(base) == 0
        out = capsys.readouterr().out
        assert "SUSPECTED-host-injection" in out and "Location" in out
    finally:
        srv.shutdown()


def test_reflection_in_body_detected(capsys):
    class App(_Base):
        def do_GET(self):
            host = self.headers.get("Host", "")
            self._send(200, f'<a href="http://{host}/reset">reset</a>')
    srv = _serve(App)
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert _one(base) == 0
        assert "SUSPECTED-host-injection" in capsys.readouterr().out
    finally:
        srv.shutdown()


def test_clean_app_is_clean(capsys):
    class App(_Base):
        def do_GET(self):
            self._send(200, '<a href="https://fixed.example/reset">reset</a>')   # ignores forged host
    srv = _serve(App)
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert _one(base) == 0
        out = capsys.readouterr().out
        assert "=> clean" in out and "SUSPECTED" not in out.split("# verdict")[0]
    finally:
        srv.shutdown()


def test_cache_poisoning_detected():
    class App(_Base):
        store: dict = {}

        def do_GET(self):
            xfh = self.headers.get("X-Forwarded-Host")
            if xfh:
                App.store[self.path] = xfh                 # a naive cache keyed on the path
            cached = App.store.get(self.path) or self.headers.get("Host", "")
            self._send(200, f'<a href="http://{cached}/x">x</a>')
    srv = _serve(App)
    base = f"http://127.0.0.1:{srv.server_port}"
    host, port = "127.0.0.1", srv.server_port
    try:
        f = hostinj.probe_cache(host, port, False, "/page", "wstghostcafe.example", 0, lambda: False)
        assert f.verdict == "SUSPECTED-cache-poison"
    finally:
        srv.shutdown()


def test_agree_required(capsys):
    srv = _serve(_Base)
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert hostinj.main(["--base", base + "/", "--all"]) == 2
        assert "pass --agree" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_list_sends_nothing(capsys):
    assert hostinj.main(["--base", "http://127.0.0.1:9/", "--list"]) == 0
    out = capsys.readouterr().out
    assert "/login" in out and "/password-reset" in out
