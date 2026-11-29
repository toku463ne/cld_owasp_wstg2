"""Resource-manipulation probe (WSTG-CLNT-06 step 2) with an injected browser driver."""
from __future__ import annotations

from wstg import cres


def _katana(tmp_path, base, *paths):
    kat = tmp_path / "katana"
    kat.mkdir()
    kat.joinpath("katana.txt").write_text("\n".join(f"{base}{p}" for p in paths) + "\n")
    return str(kat)


def _args(tmp_path, base, **extra):
    kat = _katana(tmp_path, base, "/page?img=a")
    ns = type("NS", (), {})()
    ns.base, ns.katana, ns.har = base + "/", kat, None
    ns.list, ns.request, ns.all = False, [], True
    ns.max, ns.proxy, ns.pause, ns.stop_file, ns.agree = 15, "", 0, None, True
    for k, v in extra.items():
        setattr(ns, k, v)
    return ns


def test_payload_shapes_carry_the_marker_host():
    shapes = cres._payloads("cresabc")
    assert all(cres.MARKER_HOST in p and "cresabc" in p for p in shapes)
    assert any(p.startswith("https://") for p in shapes) and any(p.startswith("//") for p in shapes)


def test_suspected_when_marker_host_is_requested(tmp_path, capsys):
    """A driver that reports a request to the marker host -> SUSPECTED-resource-manipulation."""
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": True, "hits": [f"https://{marker}/x"] if marker in url else [], "error": ""}
    assert cres.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "SUSPECTED-resource-manipulation" in out and "loaded attacker resource" in out


def test_clean_when_no_marker_request(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": True, "hits": [], "error": ""}
    assert cres.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "=> clean" in out and "SUSPECTED-resource-manipulation" not in out


def test_all_errors_report_unknown(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": False, "hits": [], "error": "Playwright not installed"}
    assert cres.run(_args(tmp_path, "http://site.test"), drive=drive) == 4
    assert "every load errored" in capsys.readouterr().err


def test_agree_required(tmp_path, capsys):
    assert cres.run(_args(tmp_path, "http://site.test", agree=False),
                    drive=lambda *a, **k: {"loaded": True, "hits": []}) == 2
    assert "pass --agree" in capsys.readouterr().err


def test_list_sends_nothing(tmp_path, capsys):
    ns = _args(tmp_path, "http://site.test")
    ns.list = True
    assert cres.run(ns, drive=lambda *a, **k: {"loaded": True, "hits": ["x"]}) == 0
    out = capsys.readouterr().out
    assert "fragment" in out and "SUSPECTED" not in out
