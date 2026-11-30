"""Usage-limit probe (WSTG-BUSL-05 step 2) against loopback apps."""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from wstg import limit


def _sid(handler) -> str:
    for part in (handler.headers.get("Cookie") or "").split(";"):
        n, _, v = part.strip().partition("=")
        if n == "sid":
            return v
    return ""


class NoLimitApp(BaseHTTPRequestHandler):
    """Every repeat succeeds identically (no use-count limit)."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send(200, b"applied-ok-xyz")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class PerSessionLimitApp(BaseHTTPRequestHandler):
    """One use per session cookie; a request with NO cookie is treated as a new session and
    always succeeds (the per-session-reset bypass)."""
    lock = threading.Lock()
    voted: set = set()

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        sid = _sid(self)
        with PerSessionLimitApp.lock:
            if sid and sid in PerSessionLimitApp.voted:
                body, code = b"already-voted-rejected", 429
            else:
                if sid:
                    PerSessionLimitApp.voted.add(sid)
                body, code = b"vote-counted", 200
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class GlobalLimitApp(BaseHTTPRequestHandler):
    """One use globally, regardless of session - a fresh session does not reset it."""
    lock = threading.Lock()
    count = 0

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with GlobalLimitApp.lock:
            GlobalLimitApp.count += 1
            first = GlobalLimitApp.count <= 1
        body, code = (b"accepted", 200) if first else (b"limit-reached", 429)
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _har(tmp_path, base, path="/vote"):
    d = tmp_path / "har-browse" / "items"
    d.mkdir(parents=True)
    entry = {"request": {"method": "POST", "url": base + path, "headers": [
        {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
        {"name": "Cookie", "value": "sid=abc"}],
        "postData": {"mimeType": "application/x-www-form-urlencoded",
                     "params": [{"name": "poll", "value": "1"}]}}, "response": {"headers": []}}
    (d / "001-user-20260101.har").write_text(json.dumps({"log": {"version": "1.2", "entries": [entry]}}))
    return str(tmp_path / "har-browse")


def _args(base, har, **kw):
    a = argparse.Namespace(base=base, har=har, list=False, request=1, repeat=5,
                           reset_session=False, pause=0, stop_file=None, agree=True)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_list(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "POST /vote" in out and "params=poll" in out


def test_no_limit(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), repeat=6))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-no-limit" in out


def test_limit_observed(tmp_path, capsys):
    PerSessionLimitApp.voted = set()
    srv, base = _serve(PerSessionLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), repeat=5))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "limit-observed" in out and "use #2" in out


def test_session_reset_bypass(tmp_path, capsys):
    PerSessionLimitApp.voted = set()
    srv, base = _serve(PerSessionLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), repeat=5, reset_session=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-session-reset-bypass" in out


def test_no_bypass_when_global(tmp_path, capsys):
    GlobalLimitApp.count = 0
    srv, base = _serve(GlobalLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), repeat=5, reset_session=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "limit-observed" in out
    assert "SUSPECTED-session-reset-bypass" not in out
    assert "does not look" in out


def test_needs_agree(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), agree=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--agree" in capsys.readouterr().err


def test_request_out_of_range(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    try:
        rc = limit.run(_args(base, _har(tmp_path, base), request=9))
    finally:
        srv.shutdown()
    assert rc == 2 and "--request must be" in capsys.readouterr().err


def test_bodies_not_printed(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    try:
        limit.run(_args(base, _har(tmp_path, base)))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert "applied-ok-xyz" not in out        # response body never printed
    assert "200, " in out                       # per-use status/size is printed


def _add_entry(har_dir, url):
    p = next((Path(har_dir) / "items").glob("*.har"))
    doc = json.loads(p.read_text())
    e = json.loads(json.dumps(doc["log"]["entries"][0]))
    e["request"]["url"] = url
    doc["log"]["entries"].append(e)
    p.write_text(json.dumps(doc))


def test_several_requests_in_turn(tmp_path, capsys):
    srv, base = _serve(NoLimitApp)
    har = _har(tmp_path, base)
    _add_entry(har, base + "/vote2")
    try:
        rc = limit.run(_args(base, har, request=[1, 2], repeat=3))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and out.count("# verdict: SUSPECTED-no-limit") == 2
    assert "# summary: 2 request(s) probed" in out and "#2 " in out


def test_stop_file_skips_the_rest(tmp_path, capsys, monkeypatch):
    srv, base = _serve(NoLimitApp)
    har = _har(tmp_path, base)
    _add_entry(har, base + "/vote2")
    stop = tmp_path / "stop"
    real = limit._probe_one

    def once(*a, **k):
        res = real(*a, **k)
        stop.write_text("stop")
        return res
    monkeypatch.setattr(limit, "_probe_one", once)
    try:
        rc = limit.run(_args(base, har, request=[1, 2], repeat=3, stop_file=str(stop)))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "1 selected request(s) not probed" in out
