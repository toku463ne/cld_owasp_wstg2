"""Client-supplied source-IP trust probe (WSTG-INPV-17) against a loopback target."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from wstg import xff


class App(BaseHTTPRequestHandler):
    # /webinfo echoes the client IP taken from X-Forwarded-For (the vulnerable behaviour);
    # /real echoes a fixed real address and ignores client headers; /plain echoes nothing.
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        xff_hdr = self.headers.get("X-Forwarded-For", "")
        body = "<html>nothing</html>"
        if u.path == "/webinfo":
            ip = xff_hdr or "203.0.0.1"                      # trusts the client header
            body = json.dumps({"IP": ip})
        elif u.path == "/real":
            body = json.dumps({"IP": "198.51.100.7"})        # fixed, ignores the header
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _katana(tmp_path, base, paths):
    d = tmp_path / "katana"
    d.mkdir()
    (d / "katana.txt").write_text("\n".join(base + p for p in paths) + "\n")
    return d


def test_detects_trusted_xff(tmp_path, app, capsys):
    kat = _katana(tmp_path, app, ["/webinfo", "/real", "/plain"])
    assert xff.main(["--base", app + "/", "--katana", str(kat)]) == 0
    out = capsys.readouterr().out
    assert "/webinfo [200]: TRUSTS a client source-IP header -> X-Forwarded-For" in out
    assert "/real [200]: not reflected" in out
    assert "endpoint(s) trust a client-supplied source-IP header" in out
    # the probe names where the marker was echoed, it does not print the marker IP itself
    assert "203.0.113." not in out


def test_clean_target_passes(tmp_path, app, capsys):
    kat = _katana(tmp_path, app, ["/real", "/plain"])
    assert xff.main(["--base", app + "/", "--katana", str(kat)]) == 0
    out = capsys.readouterr().out
    assert "no endpoint echoed a client-supplied source-IP header" in out


def test_ip_hint_endpoint_is_probed_first(tmp_path, app):
    kat_dir = _katana(tmp_path, app, ["/plain", "/real", "/webinfo"])
    urls = xff.candidate_urls(app + "/", kat_dir, None)
    # /webinfo (an IP-hinting name) sorts ahead of the plain pages
    hints = [u for u in urls if "/webinfo" in u]
    assert hints and urls.index(hints[0]) < urls.index(f"{app}/plain")


def test_nothing_to_probe_without_root_is_still_root(tmp_path, app, capsys):
    # with no crawl/har the root itself is always a candidate
    assert xff.main(["--base", app + "/"]) == 0
    out = capsys.readouterr().out
    assert "1 candidate URL(s)" in out
