"""postMessage safety analyser (WSTG-CLNT-11 step 2)."""
from __future__ import annotations

import json

import pytest

from wstg import pmsg


def test_unchecked_receiver():
    text = 'window.addEventListener("message", function(e){ document.body.innerHTML = e.data; });'
    recv, send = pmsg.scan_text(text)
    assert recv == [("UNCHECKED", 1, recv[0][2])] and not send


def test_checked_receiver():
    text = ('window.addEventListener("message", function(ev){'
            ' if (ev.origin !== "https://trusted.test") return; use(ev.data); });')
    recv, _ = pmsg.scan_text(text)
    assert recv[0][0] == "checks-origin"


def test_onmessage_handler():
    recv, _ = pmsg.scan_text("window.onmessage = function(e){ run(e.data); };")
    assert recv[0][0] == "UNCHECKED"


def test_wildcard_and_specific_sender():
    text = 'a.postMessage(secret, "*"); b.postMessage(x, "https://trusted.test");'
    _, send = pmsg.scan_text(text)
    verdicts = [v for v, _, _ in send]
    assert verdicts == ["wildcard", "specific-target"]


def test_adjacent_handlers_do_not_bleed():
    # the first handler has no origin check; the second does. They must be judged separately.
    text = ('addEventListener("message", function(e){ sink(e.data); });\n'
            'addEventListener("message", function(e){ if(e.origin==="x") ok(); });')
    recv, _ = pmsg.scan_text(text)
    assert [v for v, _, _ in recv] == ["UNCHECKED", "checks-origin"]


def test_run_over_dir(tmp_path, capsys):
    (tmp_path / "a.js").write_text('onmessage = function(e){ eval(e.data); };')
    (tmp_path / "safe.js").write_text('b.postMessage(d, location.origin);')
    (tmp_path / "ignore.txt").write_text('addEventListener("message", x)')   # wrong suffix
    rc = pmsg.run([str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SUSPECTED-web-messaging" in out and "UNCHECKED" in out
    assert "ignore.txt" not in out


def test_run_no_usage(tmp_path, capsys):
    (tmp_path / "a.js").write_text("console.log('hi');")
    rc = pmsg.run([str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0 and "no postMessage receiver or sender" in out


def _capture(tmp_path):
    """A har-browse capture folder with a HAR (JS body) and a DOM snapshot."""
    items = tmp_path / "har-browse" / "items"
    items.mkdir(parents=True)
    har = {"log": {"entries": [
        {"request": {"url": "https://site.test/app.js"},
         "response": {"content": {"mimeType": "application/javascript",
                                  "text": "addEventListener('message', function(e){ el.innerHTML = e.data; });"}}},
        {"request": {"url": "https://site.test/style.css"},
         "response": {"content": {"mimeType": "text/css", "text": "addEventListener('message', nope)"}}},
    ]}}
    (items / "0001-user.har").write_text(json.dumps(har))
    (items / "dom-0001-user.jsonl").write_text(
        json.dumps({"url": "https://site.test/home", "html": "<script>w.postMessage(secret, '*')</script>"}) + "\nnot json\n")
    (items / "storage.json").write_text('{"cookies": []}')
    return tmp_path / "har-browse"


def test_run_reads_har_and_dom(tmp_path, capsys):
    rc = pmsg.run([str(_capture(tmp_path))])
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-web-messaging" in out
    assert "receiver UNCHECKED" in out and "HAR 0001-user.har" in out       # from the HAR JS body
    assert "sender   wildcard" in out and "DOM /home" in out                 # from the DOM snapshot
    assert "style.css" not in out                                            # a CSS body is not scanned


def test_run_exit_4_when_nothing_to_read(tmp_path, capsys):
    (tmp_path / "har-browse").mkdir()
    assert pmsg.run([str(tmp_path / "har-browse")]) == 4
    cap = capsys.readouterr()
    assert "no HAR file" in cap.err and "no postMessage receiver" not in cap.out


def test_evidence_is_auto_over_the_har():
    from wstg import catalog
    ev = catalog.load().evidence["web-messaging-tests"]
    assert ev.kind == "auto" and ev.passive and ev.inputs == ("har-browse",)
    assert ev.argv == ("wstg-pmsg", "{ev:har-browse}")
