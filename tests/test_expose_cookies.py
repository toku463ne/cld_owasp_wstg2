"""Internal-address exposure (WSTG-CONF-02) and session-cookie attribute scan (WSTG-SESS-02).

Both read already-collected evidence; the cookie scan's one network seam (entrypoints.fetch)
is monkeypatched, so nothing is sent.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from wstg import cookiescan, expose
from wstg import entrypoints as ep


# ---- helpers ------------------------------------------------------------------


def _katana(dirpath: Path, urls: list[str]) -> Path:
    d = dirpath / "katana-crawl"
    d.mkdir()
    (d / "katana.txt").write_text("\n".join(urls) + "\n")
    return d


def _har(dirpath: Path, entries: list[dict], name: str = "user.har") -> Path:
    d = dirpath / "har-browse"
    (d / "items").mkdir(parents=True)
    (d / "items" / name).write_text(json.dumps({"log": {"entries": entries}}))
    return d


def _entry(url: str, *, status: int = 200, headers: list | None = None, body: str = "") -> dict:
    return {"request": {"method": "GET", "url": url},
            "response": {"status": status, "headers": headers or [],
                         "content": {"text": body}}}


# ---- internal_kind classifier -------------------------------------------------


@pytest.mark.parametrize("addr,expected_internal", [
    ("192.168.2.16", True),
    ("10.0.0.5", True),
    ("172.16.9.9", True),
    ("127.0.0.1", True),
    ("169.254.1.1", True),         # link-local
    ("100.64.0.1", True),          # CGNAT
    ("fc00::1", True),             # IPv6 unique-local
    ("8.8.8.8", False),            # global
    ("192.0.2.5", False),          # documentation range (project's own examples)
    ("203.0.113.9", False),        # documentation range
    ("not.an.ip", False),
])
def test_internal_kind(addr, expected_internal):
    assert (expose.internal_kind(addr) is not None) == expected_internal


# ---- wstg-expose --------------------------------------------------------------


def test_expose_finds_internal_ip_in_katana(tmp_path, capsys):
    kat = _katana(tmp_path, [
        "https://wwwtest.example.com/cyber/pages/SPC_InternationalRechargeForm.aspx",
        "http://192.168.2.16/cyber/spc/asp/deny.asp",
        "https://wwwtest.example.com/personal/rates/eng/",
    ])
    rc = expose.main(["--base", "https://wwwtest.example.com/", "--katana", str(kat)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "192.168.2.16" in out
    assert "RFC1918 private" in out
    assert "1 internal address" in out
    # the public documentation host is not reported
    assert "wwwtest.example.com" not in out.split("# verdict")[0].replace(
        "check on wwwtest.example.com", "")


def test_expose_flags_plain_http_redirect_in_har(tmp_path, capsys):
    har = _har(tmp_path, [
        _entry("https://wwwtest.example.com/pay",
               status=302,
               headers=[{"name": "Location", "value": "http://192.168.2.16/cyber/spc/asp/deny.asp"}]),
        _entry("https://wwwtest.example.com/x",
               headers=[{"name": "X-Backend-Server", "value": "10.1.2.3:8080"}],
               body="nothing here"),
    ])
    rc = expose.main(["--base", "https://wwwtest.example.com/", "--har", str(har)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "192.168.2.16" in out and "over plain HTTP" in out
    assert "10.1.2.3" in out and "X-Backend-Server" in out


def test_expose_body_scan_and_clean_pass(tmp_path, capsys):
    har = _har(tmp_path, [
        _entry("https://wwwtest.example.com/a", body="connect to 172.16.0.9 then retry"),
    ])
    rc = expose.main(["--base", "https://wwwtest.example.com/", "--har", str(har)])
    out = capsys.readouterr().out
    assert "172.16.0.9" in out and "response body" in out

    clean = _har(tmp_path / "clean", [_entry("https://wwwtest.example.com/a", body="all public 8.8.8.8")])
    (tmp_path / "clean").mkdir(exist_ok=True)
    rc2 = expose.main(["--base", "https://wwwtest.example.com/", "--har", str(clean)])
    out2 = capsys.readouterr().out
    assert rc2 == 0 and "no internal address exposed" in out2


def test_expose_nothing_to_read(tmp_path, capsys):
    rc = expose.main(["--base", "https://wwwtest.example.com/"])
    assert rc == 4
    assert "nothing to read" in capsys.readouterr().out


# ---- wstg-cookies -------------------------------------------------------------


def test_cookie_parse_set_cookie():
    name, flags, samesite, path, dom = cookiescan._parse_set_cookie(
        "ASPSESSIONIDAACQTBCT=IHCD...; path=/")
    assert name == "ASPSESSIONIDAACQTBCT"
    assert not ({"secure", "httponly", "samesite"} & flags) and path == "/" and dom is False
    name, flags, samesite, path, dom = cookiescan._parse_set_cookie(
        "ASP.NET_SessionId=x; path=/app; secure; HttpOnly; SameSite=Lax; Domain=example.com")
    assert {"secure", "httponly", "samesite"} <= flags and samesite == "lax"
    assert path == "/app" and dom is True


def test_cookie_candidate_paths_priority(tmp_path):
    kat = _katana(tmp_path, [
        "https://wwwtest.example.com/personal/rates/eng/",
        "https://wwwtest.example.com/cyber/New_Default.asp?lang=eng",
        "https://wwwtest.example.com/style.css",            # static, skipped
        "https://other.example.com/cyber/login.asp",        # off-host, skipped
    ])
    paths = cookiescan.candidate_paths("https://wwwtest.example.com/", kat, None)
    assert paths[0] == "/"                                   # root first (synthesised)
    # the .asp login path is ranked ahead of the plain content page
    assert paths.index("/cyber/New_Default.asp") < paths.index("/personal/rates/eng/")
    assert "/style.css" not in paths


def test_cookie_scan_flags_classic_asp(tmp_path, capsys, monkeypatch):
    kat = _katana(tmp_path, [
        "https://wwwtest.example.com/cyber/New_Default.asp?lang=eng",
        "https://wwwtest.example.com/eng/myaccount",
    ])

    def fake_fetch(url, cookie="", **kw):
        if "New_Default.asp" in url:
            h = [("Set-Cookie", "ASPSESSIONIDAACQTBCT=IHCDPICD; path=/")]
        elif url.endswith("/eng/myaccount"):
            h = [("Set-Cookie", "ASP.NET_SessionId=abc; path=/eng; secure; HttpOnly; SameSite=Lax")]
        else:
            h = []
        return ep.Answer(200, 100, "text/html", "", "", headers=h)

    monkeypatch.setattr(cookiescan.ep, "fetch", fake_fetch)
    rc = cookiescan.main(["--base", "https://wwwtest.example.com/", "--katana", str(kat)])
    out = capsys.readouterr().out
    assert rc == 0
    # the Classic ASP cookie is flagged weak (no Secure, no HttpOnly, no SameSite, Path=/)
    assert "ASPSESSIONIDAACQTBCT: WEAK" in out
    assert "no Secure" in out and "no HttpOnly" in out
    # the correctly-set ASP.NET cookie is OK
    assert "ASP.NET_SessionId: OK" in out
    assert "1 session/authentication cookie(s) with a weak attribute" in out


def test_cookie_scan_no_cookie(tmp_path, capsys, monkeypatch):
    kat = _katana(tmp_path, ["https://wwwtest.example.com/plain"])
    monkeypatch.setattr(cookiescan.ep, "fetch",
                        lambda url, cookie="", **kw: ep.Answer(200, 10, "text/html", "", "", headers=[]))
    rc = cookiescan.main(["--base", "https://wwwtest.example.com/", "--katana", str(kat)])
    out = capsys.readouterr().out
    assert rc == 0 and "no session cookie set anonymously" in out
