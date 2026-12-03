"""SSRF probe (WSTG-INPV-19 step 2) against loopback apps."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from wstg import ssrf


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _val(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        return q.get("url", [""])[0]

    def _send(self, body):
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class VulnApp(_Base):
    """A server that actually fetches ?url and reflects what it got (SSRF)."""
    def do_GET(self):
        v = self._val()
        if v.startswith("file://"):
            self._send("root:x:0:0:root:/root:/bin/bash\n")
        elif "169.254.169.254" in v:
            self._send("ami-id\nhostname\niam/\nsecurity-credentials/\n")
        elif "6379" in v:
            self._send("redis_version:7.0.11\nused_memory:1024\n")
        else:
            self._send("<p>fetched</p>")


class SafeApp(_Base):
    def do_GET(self):
        self._send("<p>invalid url</p>")                 # ignores ?url, fetches nothing


def _katana(tmp_path, base, path):
    kat = tmp_path / "katana"
    kat.mkdir()
    (kat / "katana.txt").write_text(f"{base}{path}\n")
    return str(kat)


def test_candidates_keep_url_inputs_only(tmp_path):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a&id=5&next=/dash")
    try:
        cands = ssrf.candidates(base, __import__("pathlib").Path(kat), None)
        names = {name for _, name in cands}
        assert "url" in names and "next" in names and "id" not in names   # id is not URL-taking
    finally:
        srv.shutdown()


def test_file_and_metadata_reflection_detected(tmp_path, capsys):
    srv = _serve(VulnApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "SUSPECTED-ssrf" in out
        assert "file" in out and ("metadata" in out or "aws" in out)
        assert "1 in-band SSRF lead" in out
    finally:
        srv.shutdown()


def test_safe_app_is_clean(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "=> clean" in out and "SUSPECTED-ssrf" not in out
    finally:
        srv.shutdown()


def test_schemes_opt_in_detects_redis(tmp_path, capsys):
    srv = _serve(VulnApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        # without --agree-schemes the gopher/dict payloads are not sent, so no redis hit
        ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree"])
        assert "redis" not in capsys.readouterr().out
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree", "--agree-schemes"]) == 0
        assert "redis_version" in capsys.readouterr().out
    finally:
        srv.shutdown()


def test_oob_emits_token_and_reports_sent(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree",
                          "--oob", "oast.example"]) == 0
        out = capsys.readouterr().out
        assert "OOB token: wstgssrf" in out and "oob-sent" in out
    finally:
        srv.shutdown()


def test_agree_required(tmp_path, capsys):
    srv = _serve(SafeApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all"]) == 2
        assert "pass --agree" in capsys.readouterr().err
    finally:
        srv.shutdown()


def test_list_sends_nothing(tmp_path, capsys):
    srv = _serve(VulnApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--list"]) == 0
        out = capsys.readouterr().out
        assert "url" in out and "SUSPECTED" not in out
    finally:
        srv.shutdown()


class ReflectApp(_Base):
    """Reflects ?url verbatim but fetches nothing - a reflected payload must not be a hit:
    the GCP metadata URL itself contains the string 'computeMetadata'."""
    def do_GET(self):
        self._send(f"<p>you asked for {self._val()}</p>")


def test_reflected_payload_is_not_a_hit(tmp_path, capsys):
    srv = _serve(ReflectApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "=> clean" in out and "SUSPECTED-ssrf" not in out   # reflection of computeMetadata is not SSRF
        assert "metadata http://metadata.google.internal" in out   # but the transcript shows it was sent
    finally:
        srv.shutdown()


def test_transcript_lists_every_payload(tmp_path, capsys):
    srv = _serve(VulnApp)
    base = f"http://127.0.0.1:{srv.server_port}"
    kat = _katana(tmp_path, base, "/fetch?url=http://ex.test/a")
    try:
        assert ssrf.main(["--base", base + "/", "--katana", kat, "--all", "--agree"]) == 0
        out = capsys.readouterr().out
        assert "baseline -> status 200" in out
        assert "file file:///etc/passwd -> status 200" in out and "MATCHED /root:" in out
        assert "loopback http://127.0.0.1/ -> status 200" in out   # a no-signature payload is still in the transcript
    finally:
        srv.shutdown()
