"""Open-redirect probe (WSTG-CLNT-04 step 2) against loopback apps."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from wstg import openredir as o


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _val(self, key="next"):
        return parse_qs(urlsplit(self.path).query, keep_blank_values=True).get(key, [""])[0]


class RedirectApp(_Base):
    """Sends a 302 to whatever ?next says (open redirect)."""
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", self._val() or "/")
        self.send_header("Content-Length", "0")
        self.end_headers()


class SafeApp(_Base):
    """Only ever redirects to a fixed local path (allow-listed)."""
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "/dashboard")
        self.send_header("Content-Length", "0")
        self.end_headers()


def _katana(tmp_path, base, path):
    kat = tmp_path / "katana"
    kat.mkdir()
    (kat / "katana.txt").write_text(f"{base}{path}\n")
    return str(kat)


def test_candidates_keep_redirect_names(tmp_path):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/login?next=/a&theme=dark&return=/b")
    try:
        import pathlib
        names = {n for _, n in o.candidates(base, pathlib.Path(kat), None)}
        assert "next" in names and "return" in names and "theme" not in names
    finally:
        srv.shutdown()


def test_location_open_redirect_detected(tmp_path, capsys):
    srv = _serve(RedirectApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/login?next=/home")
    try:
        assert o.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "SUSPECTED-open-redirect" in out and "Location" in out
    finally:
        srv.shutdown()


def test_safe_allowlist_is_clean(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/login?next=/home")
    try:
        assert o.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "=> clean" in out and "SUSPECTED-open-redirect" not in out
    finally:
        srv.shutdown()


def test_js_sink_and_reflection_classify():
    assert o._classify(o.Answer(200, body='x.location.replace("https://wstg-redirect.example/")'))[0] == "SUSPECTED-open-redirect"
    assert o._classify(o.Answer(200, body='<meta http-equiv="refresh" content="0;url=//wstg-redirect.example/">'))[0] == "SUSPECTED-open-redirect"
    assert o._classify(o.Answer(200, body="see wstg-redirect.example here"))[0] == "reflected"


def test_agree_required(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/login?next=/home")
    try:
        assert o.main(["--base", base + "/", "--katana", kat, "--all"]) == 2
        assert "pass --agree" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_all_with_no_redirect_input_is_a_clean_pass(tmp_path, capsys):
    # the crawl has a URL but no redirect-controlling parameter: --all has nothing to
    # probe. That is a complete collection (exit 0), not a usage error (exit 2).
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/articles?theme=dark&page=2")
    try:
        assert o.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "0 redirect input(s)" in out and "nothing to probe" in out
    finally:
        srv.shutdown()


def test_list_sends_nothing(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/login?next=/home")
    try:
        assert o.main(["--base", base + "/", "--katana", kat, "--list"]) == 0
        assert "next" in capsys.readouterr().out
    finally:
        srv.shutdown()
