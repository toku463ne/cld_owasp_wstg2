"""WebSocket handshake probe (WSTG-CLNT-10 step 2)."""
from __future__ import annotations

import argparse
import socket
import threading

import pytest

from wstg import ws


# ---- endpoint discovery -----------------------------------------------------------

def test_find_endpoints_filters_to_host(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "app.js").write_text('var s = new WebSocket("wss://site.test/live");\n'
                                 'other = "ws://evil.test/x";\n'
                                 'u = "wss://site.test/live";\n')   # dup
    eps = ws.find_endpoints(site, "site.test", [])
    assert eps == ["wss://site.test/live"]       # off-host dropped, dedup


def test_find_endpoints_extra_cli(tmp_path):
    eps = ws.find_endpoints(None, "site.test", ["ws://site.test/a", "wss://nope.test/b"])
    assert eps == ["ws://site.test/a"]


# ---- probe logic with an injected handshake ---------------------------------------

def test_probe_insecure_and_no_origin_check():
    def hs(url, origin, cookie, timeout=0):
        return {"status": 101, "accepted": True, "error": ""}
    verdict, flags = ws.probe("ws://site.test/live", "https://evil.example", "sid=1", handshake=hs)
    assert verdict == "SUSPECTED-websocket"
    assert "insecure-transport" in flags and "no-origin-check" in flags and "handshake-no-auth" in flags


def test_probe_origin_rejected_is_ok():
    def hs(url, origin, cookie, timeout=0):
        return {"status": 403, "accepted": False, "error": ""}
    verdict, flags = ws.probe("wss://site.test/live", "https://evil.example", "sid=1", handshake=hs)
    assert verdict == "ok" and flags == []


def test_probe_no_origin_check_but_auth_required():
    def hs(url, origin, cookie, timeout=0):
        return {"status": 101 if cookie else 401, "accepted": bool(cookie), "error": ""}
    verdict, flags = ws.probe("wss://site.test/live", "https://evil.example", "sid=1", handshake=hs)
    assert verdict == "SUSPECTED-websocket" and "no-origin-check" in flags and "handshake-no-auth" not in flags


def _args(base, assets=None, **kw):
    a = argparse.Namespace(base=base, assets=assets, har=None, ws=["wss://site.test/live"],
                           list=False, all=True, pause=0, stop_file=None)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_run_suspected(capsys):
    def hs(url, origin, cookie, timeout=0):
        return {"status": 101, "accepted": True, "error": ""}
    rc = ws.run(_args("https://site.test"), handshake=hs)
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-websocket" in out and "no-origin-check" in out


def test_run_all_errors_unknown(capsys):
    def hs(url, origin, cookie, timeout=0):
        return {"status": 0, "accepted": False, "error": "Connection refused"}
    rc = ws.run(_args("https://site.test"), handshake=hs)
    assert rc == 4 and "every handshake failed" in capsys.readouterr().err


def test_run_list(capsys):
    rc = ws.run(_args("https://site.test", list=True), handshake=lambda *a, **k: {"accepted": True})
    out = capsys.readouterr().out
    assert rc == 0 and "wss://site.test/live" in out and "SUSPECTED" not in out


def test_run_all_required(capsys):
    rc = ws.run(_args("https://site.test", all=False), handshake=lambda *a, **k: {"accepted": True})
    assert rc == 2 and "--all" in capsys.readouterr().err


def test_run_no_endpoint_is_a_clean_pass(capsys):
    # a site with no WebSocket: WSTG-CLNT-10 has nothing to test (N/A), a complete collection
    rc = ws.run(_args("https://site.test", ws=[]), handshake=lambda *a, **k: {"accepted": True})
    out = capsys.readouterr().out
    assert rc == 0 and "nothing to probe" in out


# ---- the real _handshake over a loopback socket -----------------------------------

def test_real_handshake_101():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen = {}

    def serve():
        conn, _ = srv.accept()
        seen["req"] = conn.recv(4096).decode("latin-1", "replace")
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        r = ws._handshake(f"ws://127.0.0.1:{port}/live", "https://evil.example", "sid=1")
    finally:
        srv.close()
    assert r["accepted"] and r["status"] == 101
    assert "Upgrade: websocket" in seen["req"] and "Origin: https://evil.example" in seen["req"]
