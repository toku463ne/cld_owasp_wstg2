"""Application-misuse probe (WSTG-BUSL-07 step 1, active-defence half) against loopback apps."""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from wstg import misuse


class NoDefenceApp(BaseHTTPRequestHandler):
    """Answers every request 200 identically - no rate limit or block."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        self._send(200, b"home page content")

    def _send(self, code, body, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for h, v in (headers or {}).items():
            self.send_header(h, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class RateLimitApp(BaseHTTPRequestHandler):
    """Allows a few requests, then returns 429 with Retry-After (a rate limit kicks in)."""
    lock = threading.Lock()
    count = 0
    limit = 5

    def log_message(self, *a):
        pass

    def do_GET(self):
        with RateLimitApp.lock:
            RateLimitApp.count += 1
            over = RateLimitApp.count > RateLimitApp.limit
        if over:
            body = b"<h1>Too Many Requests</h1>"
            self.send_response(429)
            self.send_header("Retry-After", "30")
        else:
            body = b"home page content"
            self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class BotBlockApp(BaseHTTPRequestHandler):
    """A scanner User-Agent is challenged; a browser is served normally."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        ua = self.headers.get("User-Agent", "")
        if "sqlmap" in ua.lower():
            body = b"Attention Required! Please verify you are human (captcha)."
        else:
            body = b"home page content"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _har(tmp_path, base, path="/dashboard"):
    d = tmp_path / "har-browse" / "items"
    d.mkdir(parents=True)
    entry = {"request": {"method": "GET", "url": base + path,
                         "headers": [{"name": "Cookie", "value": "sid=abc"}]}, "response": {"headers": []}}
    (d / "001-user-20260101.har").write_text(json.dumps({"log": {"version": "1.2", "entries": [entry]}}))
    return str(tmp_path / "har-browse")


def _args(base, har, **kw):
    a = argparse.Namespace(base=base, har=har, list=False, request=1, burst=10,
                           bot_ua=False, pause=0, stop_file=None, agree=True)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_list_keeps_plain_gets(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "GET /dashboard" in out        # a plain GET is kept (forge would drop it)


def test_no_active_defence(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), burst=12))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-no-active-defence" in out


def test_rate_limit_onset_detected(tmp_path, capsys):
    RateLimitApp.count = 0
    srv, base = _serve(RateLimitApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), burst=10))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "active-defence-observed" in out
    assert "request #6" in out and ("429" in out or "Retry-After" in out)


def test_bot_ua_distinguished(tmp_path, capsys):
    srv, base = _serve(BotBlockApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), burst=3, bot_ua=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "bot-defence-observed" in out


def test_bot_ua_not_distinguished(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), burst=3, bot_ua=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-no-bot-defence" in out


def test_needs_agree(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), agree=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--agree" in capsys.readouterr().err


def test_request_out_of_range(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        rc = misuse.run(_args(base, _har(tmp_path, base), request=9))
    finally:
        srv.shutdown()
    assert rc == 2 and "--request must be" in capsys.readouterr().err


def test_bodies_not_printed(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    try:
        misuse.run(_args(base, _har(tmp_path, base), burst=3))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert "home page content" not in out        # body never printed
    assert "200 " in out                           # status/size/hash shown


def _add_entry(har_dir, url):
    p = next((Path(har_dir) / "items").glob("*.har"))
    doc = json.loads(p.read_text())
    e = json.loads(json.dumps(doc["log"]["entries"][0]))
    e["request"]["url"] = url
    doc["log"]["entries"].append(e)
    p.write_text(json.dumps(doc))


def test_several_requests_in_turn(tmp_path, capsys):
    srv, base = _serve(NoDefenceApp)
    har = _har(tmp_path, base)
    _add_entry(har, base + "/dashboard2")
    try:
        rc = misuse.run(_args(base, har, request=[1, 2], burst=3))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and out.count("# verdict: SUSPECTED-no-active-defence") == 2
    assert "# summary: 2 request(s) probed" in out and "#2 " in out


def test_stop_file_skips_the_rest(tmp_path, capsys, monkeypatch):
    srv, base = _serve(NoDefenceApp)
    har = _har(tmp_path, base)
    _add_entry(har, base + "/dashboard2")
    stop = tmp_path / "stop"
    real = misuse._probe_one

    def once(*a, **k):
        res = real(*a, **k)
        stop.write_text("stop")
        return res
    monkeypatch.setattr(misuse, "_probe_one", once)
    try:
        rc = misuse.run(_args(base, har, request=[1, 2], burst=3, stop_file=str(stop)))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "1 selected request(s) not probed" in out
