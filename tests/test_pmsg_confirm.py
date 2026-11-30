"""Cross-origin postMessage confirmation (WSTG-CLNT-11 step 2) with an injected browser driver."""
from __future__ import annotations

from wstg import pmsg_confirm as confirm


def _katana(tmp_path, base, *paths):
    kat = tmp_path / "katana"
    kat.mkdir()
    kat.joinpath("katana.txt").write_text("\n".join(f"{base}{p}" for p in paths) + "\n")
    return str(kat)


def _args(tmp_path, base, **extra):
    kat = _katana(tmp_path, base, "/inbox")
    ns = type("NS", (), {})()
    ns.base, ns.katana, ns.har = base + "/", kat, None
    ns.list, ns.request, ns.all = False, [], True
    ns.max, ns.proxy, ns.pause, ns.stop_file, ns.agree = 15, "", 0, None, True
    for k, v in extra.items():
        setattr(ns, k, v)
    return ns


def test_payloads_carry_the_marker():
    p = confirm._payloads("pmsgabc")
    assert "pmsgabc" in p and isinstance(p[1], dict)
    assert all(v == "pmsgabc" for v in p[1].values()) and "html" in p[1] and "cmd" in p[1]


def test_attacker_doc_frames_target_and_posts():
    doc = confirm._attacker_doc("https://site.test/inbox", "mk1")
    assert "https://site.test/inbox" in doc and "postMessage" in doc and "mk1" in doc


def test_accepted_when_marker_reaches_a_sink(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": True, "recv": 1, "sink": True, "error": ""}
    assert confirm.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "ACCEPTED" in out and "reached a DOM/eval sink" in out and "receiver(s) accepted" in out


def test_receiver_but_no_sink(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": True, "recv": 2, "sink": False, "error": ""}
    assert confirm.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "receiver-no-sink" in out and "ACCEPTED" not in out


def test_no_receiver(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": True, "recv": 0, "sink": False, "error": ""}
    assert confirm.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    assert "no-receiver" in capsys.readouterr().out


def test_all_errors_report_unknown(tmp_path, capsys):
    def drive(url, state, proxy, marker, timeout_ms=0):
        return {"loaded": False, "recv": 0, "sink": False, "error": "Playwright not installed"}
    assert confirm.run(_args(tmp_path, "http://site.test"), drive=drive) == 4
    assert "every load errored" in capsys.readouterr().err


def test_agree_required(tmp_path, capsys):
    assert confirm.run(_args(tmp_path, "http://site.test", agree=False),
                       drive=lambda *a, **k: {"loaded": True, "sink": True}) == 2
    assert "pass --agree" in capsys.readouterr().err


def test_list_sends_nothing(tmp_path, capsys):
    ns = _args(tmp_path, "http://site.test")
    ns.list = True
    assert confirm.run(ns, drive=lambda *a, **k: {"loaded": True, "sink": True}) == 0
    out = capsys.readouterr().out
    assert "/inbox" in out and "ACCEPTED" not in out


def test_request_out_of_range(tmp_path, capsys):
    ns = _args(tmp_path, "http://site.test", all=False, request=[99])
    assert confirm.run(ns, drive=lambda *a, **k: {"loaded": True, "sink": True}) == 2
    assert "out of range" in capsys.readouterr().err
