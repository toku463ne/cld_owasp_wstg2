"""Clickjacking confirmation (WSTG-CLNT-09 step 3) with an injected browser driver."""
from __future__ import annotations

from wstg import clickjack as cj


def _katana(tmp_path, base, *paths):
    kat = tmp_path / "katana"
    kat.mkdir()
    kat.joinpath("katana.txt").write_text("\n".join(f"{base}{p}" for p in paths) + "\n")
    return str(kat)


def _args(tmp_path, base, *paths, **extra):
    kat = _katana(tmp_path, base, *(paths or ("/account", "/public")))
    ns = type("NS", (), {})()
    ns.base, ns.katana, ns.har = base + "/", kat, None
    ns.list, ns.request, ns.all = False, [], True
    ns.max, ns.proxy, ns.pause, ns.stop_file = 15, "", 0, None
    for k, v in extra.items():
        setattr(ns, k, v)
    return ns


def test_poc_html_frames_the_target():
    html = cj.poc_html("https://site.test/account")
    assert '<iframe src="https://site.test/account"' in html


def test_framed_is_suspected_with_poc(tmp_path, capsys):
    def drive(url, state, proxy, timeout_ms=0):
        return {"framed": url.endswith("/account"), "blocked": "", "error": ""}
    assert cj.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "FRAMED" in out and "SUSPECTED-clickjacking" in out
    assert "## PoC for http://site.test/account" in out and "<iframe" in out
    assert "/public: framing-denied" in out


def test_all_denied(tmp_path, capsys):
    def drive(url, state, proxy, timeout_ms=0):
        return {"framed": False, "blocked": "Refused to display ... X-Frame-Options", "error": ""}
    assert cj.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "framing-denied" in out and "SUSPECTED-clickjacking" not in out


def test_all_errors_unknown(tmp_path, capsys):
    def drive(url, state, proxy, timeout_ms=0):
        return {"framed": False, "blocked": "", "error": "Playwright not installed"}
    assert cj.run(_args(tmp_path, "http://site.test"), drive=drive) == 4
    assert "every page errored" in capsys.readouterr().err


def test_list_frames_nothing(tmp_path, capsys):
    ns = _args(tmp_path, "http://site.test")
    ns.list = True
    assert cj.run(ns, drive=lambda *a, **k: {"framed": True}) == 0
    out = capsys.readouterr().out
    assert "/account" in out and "SUSPECTED" not in out


def test_no_request_selected(tmp_path, capsys):
    assert cj.run(_args(tmp_path, "http://site.test", all=False),
                  drive=lambda *a, **k: {"framed": True}) == 2
    assert "--request" in capsys.readouterr().err
