"""Cross-site script inclusion confirmation (WSTG-CLNT-13 step 3) with an injected driver."""
from __future__ import annotations

import json

from wstg import xssi_confirm as xssi


def _capture(tmp_path, *entries):
    items = tmp_path / "har-browse" / "items"
    items.mkdir(parents=True)
    (items / "0001-user.har").write_text(json.dumps({"log": {"entries": list(entries)}}))
    return str(tmp_path / "har-browse")


def _js(url, *, ct="application/javascript", body="x", cookie="sid", samesite="None", nosniff=False):
    headers = [{"name": "Content-Type", "value": ct}]
    if cookie:
        headers.append({"name": "Set-Cookie", "value": f"{cookie}=v" + (f"; SameSite={samesite}" if samesite else "")})
    if nosniff:
        headers.append({"name": "X-Content-Type-Options", "value": "nosniff"})
    return {"request": {"method": "GET", "url": url, "cookies": [{"name": cookie}] if cookie else []},
            "response": {"headers": headers, "content": {"text": body}}}


def _args(tmp_path, har, **extra):
    ns = type("NS", (), {})()
    ns.base, ns.har = "https://site.test/", har
    ns.list, ns.request, ns.all = False, [], True
    ns.proxy, ns.pause, ns.stop_file, ns.agree = "", 0, None, True
    for k, v in extra.items():
        setattr(ns, k, v)
    return ns


def test_with_callback_rewrites_jsonp_param():
    out = xssi._with_callback("https://site.test/api?callback=foo&x=1", "callback")
    assert "callback=__xssiCb" in out and "x=1" in out and "foo" not in out
    assert xssi._with_callback("https://site.test/data.json", None) == "https://site.test/data.json"


def test_candidates_from_har_get_only_on_host(tmp_path):
    har = _capture(tmp_path,
                   _js("https://site.test/api/me?callback=foo"),
                   _js("https://other.test/x.js"),               # different host -> dropped
                   {"request": {"method": "POST", "url": "https://site.test/p.json"},
                    "response": {"headers": [{"name": "Content-Type", "value": "application/json"}], "content": {"text": "{}"}}})
    eps = xssi.candidates("https://site.test/", har)
    paths = [e["path"] for e in eps]
    assert "/api/me" in paths and "/x.js" not in paths and "/p.json" not in paths   # POST and off-host dropped


def test_accepted_when_data_is_read(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/api/me?callback=foo"))

    def drive(src, state, proxy, timeout_ms=0):
        return {"loaded": True, "executed": True, "read": True, "channel": "jsonp", "error": ""}
    assert xssi.run(_args(tmp_path, har), drive=drive) == 0
    out = capsys.readouterr().out
    assert "ACCEPTED" in out and "data read cross-site" in out and "endpoint(s) leaked" in out


def test_executes_but_no_read_channel(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/data.json", ct="application/json", body="[1,2]"))

    def drive(src, state, proxy, timeout_ms=0):
        return {"loaded": True, "executed": True, "read": False, "channel": "", "error": ""}
    assert xssi.run(_args(tmp_path, har), drive=drive) == 0
    out = capsys.readouterr().out
    assert "executes-cross-site" in out and "ACCEPTED" not in out


def test_blocked_when_not_executable(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/data.json", ct="application/json", nosniff=True))

    def drive(src, state, proxy, timeout_ms=0):
        return {"loaded": True, "executed": False, "read": False, "channel": "", "error": ""}
    assert xssi.run(_args(tmp_path, har), drive=drive) == 0
    assert "blocked" in capsys.readouterr().out


def test_all_errors_report_unknown(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/api/me?callback=foo"))

    def drive(src, state, proxy, timeout_ms=0):
        return {"loaded": False, "executed": False, "read": False, "channel": "", "error": "Playwright not installed"}
    assert xssi.run(_args(tmp_path, har), drive=drive) == 4
    assert "every load errored" in capsys.readouterr().err


def test_agree_required(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/api/me?callback=foo"))
    assert xssi.run(_args(tmp_path, har, agree=False),
                    drive=lambda *a, **k: {"loaded": True, "read": True}) == 2
    assert "pass --agree" in capsys.readouterr().err


def test_list_sends_nothing(tmp_path, capsys):
    har = _capture(tmp_path, _js("https://site.test/api/me?callback=foo"))
    ns = _args(tmp_path, har)
    ns.list = True
    assert xssi.run(ns, drive=lambda *a, **k: {"loaded": True, "read": True}) == 0
    out = capsys.readouterr().out
    assert "/api/me" in out and "[JSONP]" in out and "ACCEPTED" not in out


def test_no_js_json_in_capture(tmp_path, capsys):
    items = tmp_path / "har-browse" / "items"
    items.mkdir(parents=True)
    (items / "0001-user.har").write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://site.test/page"},
         "response": {"headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"text": "<html>"}}}]}}))
    ns = _args(tmp_path, str(tmp_path / "har-browse"))
    ns.list = True
    assert xssi.run(ns, drive=lambda *a, **k: {}) == 0
    assert "no JS/JSON response in the capture" in capsys.readouterr().out
