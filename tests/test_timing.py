"""Response-timing side-channel measurement (WSTG-BUSL-04 step 1) against a loopback app."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from wstg import timing


# ---- unit: statistics -------------------------------------------------------------


def test_mann_whitney_separates_and_overlaps():
    a = [10.0, 11, 12, 13, 14, 15]
    far = [100.0, 101, 102, 103, 104, 105]
    same = [10.5, 11.5, 12.5, 13.5, 14.5, 15.5]
    assert timing.mann_whitney_p(a, far) < 0.01
    assert timing.mann_whitney_p(a, same) > 0.05
    assert timing.mann_whitney_p([1.0, 2], [3.0, 4]) is None       # too few points


def test_quartiles():
    q1, q3 = timing._quartiles([1, 2, 3, 4, 5])
    assert q1 == 2 and q3 == 4


# ---- integration: a loopback app that delays one class ----------------------------


class App(BaseHTTPRequestHandler):
    slow_value = "valid"       # requests whose "u" equals this are delayed
    delay = 0.03

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        if q.get("u", [""])[0] == App.slow_value:
            time.sleep(App.delay)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def _args(base, **kw):
    ns = {"base": base, "url": base + "/check", "method": "GET", "param": "u",
          "value_a": "valid", "value_b": "absent", "fixed": None, "body": False,
          "har": None, "samples": 15, "warmup": 2, "pause": 0}
    ns.update(kw)
    return type("A", (), ns)


def test_detects_a_timing_difference(app, capsys):
    App.slow_value, App.delay = "valid", 0.04
    assert timing.run(_args(app)) == 0
    out = capsys.readouterr().out
    assert "class A: n=" in out and "class B: n=" in out
    assert "DISTINGUISHABLE" in out
    assert "race (double-apply) half of BUSL-04 stays manual" in out


def test_reports_no_difference_when_timing_is_uniform(app, capsys):
    App.slow_value, App.delay = "__none__", 0.0      # neither class is delayed
    assert timing.run(_args(app)) == 0
    out = capsys.readouterr().out
    assert "NOT-DISTINGUISHABLE" in out


def test_flags_a_status_oracle(app, capsys):
    # A different response status for one class is a direct oracle, reported before timing.
    class Status(App):
        def do_GET(self):
            q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            code = 200 if q.get("u", [""])[0] == "valid" else 404
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Status)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        assert timing.run(_args(base)) == 0
    finally:
        srv.shutdown()
    assert "STATUS-DIFFERS" in capsys.readouterr().out


def test_values_are_not_printed(app, capsys):
    assert timing.run(_args(app, value_a="secret-user", value_b="other-user")) == 0
    out = capsys.readouterr().out
    assert "secret-user" not in out and "other-user" not in out
    assert "chars" in out       # masked as a length


def test_exit_4_when_nothing_answers(capsys):
    # Nothing is listening on this port.
    rc = timing.run(_args("http://127.0.0.1:1", samples=3, warmup=0))
    assert rc == 4


# ---- race / double-apply (WSTG-BUSL-04 step 2) ------------------------------------


class DoubleApplyApp(BaseHTTPRequestHandler):
    """No guard: every concurrent redeem succeeds (a non-atomic one-time operation)."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = b"coupon redeemed, balance credited"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AtomicApp(BaseHTTPRequestHandler):
    """A correct guard: the first redeem succeeds, the rest are rejected 409."""
    lock = threading.Lock()
    used = False

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        with AtomicApp.lock:
            first = not AtomicApp.used
            AtomicApp.used = True
        body, code = (b"coupon redeemed", 200) if first else (b"already redeemed", 409)
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def _har(tmp_path, base, path="/coupon/redeem"):
    d = tmp_path / "har-browse" / "items"
    d.mkdir(parents=True)
    entry = {"request": {"method": "POST", "url": base + path, "headers": [
        {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
        {"name": "Cookie", "value": "sid=abc"}],
        "postData": {"mimeType": "application/x-www-form-urlencoded",
                     "params": [{"name": "code", "value": "SAVE10"}]}}, "response": {"headers": []}}
    (d / "001-user-20260101.har").write_text(json.dumps({"log": {"version": "1.2", "entries": [entry]}}))
    return str(tmp_path / "har-browse")


def _race_args(base, har, **kw):
    import argparse
    a = argparse.Namespace(cmd="race", base=base, har=har, list=False, request=1, count=5,
                           stop_file=None, agree=True)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_race_lists_state_changing_requests(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), list=True))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and "POST /coupon/redeem" in out and "params=code" in out


def test_race_flags_double_apply(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), count=6))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0
    assert "SUSPECTED-double-apply" in out
    assert "6/6 answered" in out


def test_race_single_success_when_guard_is_atomic(tmp_path, capsys):
    AtomicApp.used = False
    srv, base = _serve(AtomicApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), count=6))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0
    assert "single-success" in out
    assert "SUSPECTED-double-apply" not in out.split("# verdict:")[1]


def test_race_needs_agree(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), agree=False))
    finally:
        srv.shutdown()
    assert rc == 2 and "--agree" in capsys.readouterr().err


def test_race_request_out_of_range(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), request=9))
    finally:
        srv.shutdown()
    assert rc == 2 and "--request must be" in capsys.readouterr().err


def test_race_several_requests_in_turn(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        rc = timing.run_race(_race_args(base, _har(tmp_path, base), request=[1, 1], count=4))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and out.count("# verdict:") == 1          # duplicates collapse to one burst


def test_race_stop_file_between_requests(tmp_path, capsys, monkeypatch):
    srv, base = _serve(DoubleApplyApp)
    stop = tmp_path / "stop"
    real = timing._race_one

    def once(*a, **k):
        stop.write_text("stop")
        return real(*a, **k)
    har = _har(tmp_path, base)
    import json as _j
    p = tmp_path / "har-browse" / "items" / "001-user-20260101.har"
    doc = _j.loads(p.read_text())
    e2 = _j.loads(_j.dumps(doc["log"]["entries"][0]))
    e2["request"]["url"] = base + "/order/place"
    doc["log"]["entries"].append(e2)
    p.write_text(_j.dumps(doc))
    monkeypatch.setattr(timing, "_race_one", once)
    try:
        rc = timing.run_race(_race_args(base, har, request=[1, 2], count=3, stop_file=str(stop)))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert rc == 0 and out.count("# verdict:") == 1
    assert "1 selected request(s) not raced" in out and "# summary: 1 request(s) raced" in out


def test_race_does_not_print_bodies(tmp_path, capsys):
    srv, base = _serve(DoubleApplyApp)
    try:
        timing.run_race(_race_args(base, _har(tmp_path, base)))
    finally:
        srv.shutdown()
    out = capsys.readouterr().out
    assert "balance credited" not in out        # body content never printed
    assert "200 " in out                          # status/size/hash groups are printed
