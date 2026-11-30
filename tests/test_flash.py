"""Flash/SWF cross-site-flashing finder (WSTG-CLNT-08 step 2)."""
from __future__ import annotations

import json

import pytest

from wstg import flash


OBJECT = (
    '<object type="application/x-shockwave-flash" data="player.swf">'
    '<param name="movie" value="player.swf">'
    '<param name="allowScriptAccess" value="always">'
    '<param name="FlashVars" value="user=guest&lang=en">'
    "</object>"
)


def test_scan_markup_object():
    swf, settings, keys = flash.scan_markup(OBJECT)
    assert "player.swf" in swf
    assert ("allowscriptaccess", "always") in settings
    assert set(keys) == {"user", "lang"}


def test_scan_markup_embed_and_swfobject():
    text = '<embed src="ads.swf" allowDomain="*"></embed> swfobject.embedSWF("main.swf", "x");'
    swf, settings, _ = flash.scan_markup(text)
    assert "ads.swf" in swf and "main.swf" in swf
    assert ("allowdomain", "*") in settings


def test_scan_har(tmp_path):
    har = tmp_path / "c.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "https://site.test/game.swf"},
         "response": {"content": {"mimeType": "application/x-shockwave-flash"}}},
        {"request": {"url": "https://site.test/app.js"},
         "response": {"content": {"mimeType": "text/javascript"}}},
    ]}}))
    swf, served = flash.scan_har(har)
    assert "https://site.test/game.swf" in swf and served


def test_run_unsafe(tmp_path, capsys):
    site = tmp_path / "site"
    site.mkdir()
    (site / "p.html").write_text(OBJECT)
    rc = flash.run([str(site)])
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-cross-site-flashing" in out and "UNSAFE" in out
    assert "user=guest" not in out                 # flashvars values hidden
    assert "keys: lang, user" in out or "keys: user, lang" in out


def test_run_swf_present_no_unsafe_setting(tmp_path, capsys):
    site = tmp_path / "site"
    site.mkdir()
    (site / "p.html").write_text('<embed src="safe.swf" allowScriptAccess="never"></embed>')
    rc = flash.run([str(site)])
    out = capsys.readouterr().out
    assert rc == 0 and "SUSPECTED-cross-site-flashing" not in out
    assert "safe.swf" in out and "no unsafe embed setting" in out


def test_run_no_flash(tmp_path, capsys):
    site = tmp_path / "site"
    site.mkdir()
    (site / "p.html").write_text("<html><body>no flash here</body></html>")
    (site / "ignore.txt").write_text("player.swf")   # wrong suffix, not scanned
    rc = flash.run([str(site)])
    out = capsys.readouterr().out
    assert rc == 0 and "no Flash content found" in out


def test_run_finds_swf_in_har(tmp_path, capsys):
    items = tmp_path / "items"
    items.mkdir()
    (items / "c.har").write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "https://site.test/legacy.swf"}, "response": {"content": {"mimeType": "x"}}},
    ]}}))
    rc = flash.run([str(items)])
    out = capsys.readouterr().out
    assert rc == 0 and "legacy.swf" in out


def test_run_over_capture_folder(tmp_path, capsys):
    """flash-tests runs `wstg-flash {ev:har-browse}`: a capture folder with HARs under items/
    and DOM snapshots beside them."""
    items = tmp_path / "har-browse" / "items"
    items.mkdir(parents=True)
    (items / "0001-user-20261130.har").write_text(json.dumps({"log": {"entries": [
        {"request": {"url": "https://site.test/media/intro.swf?v=1"},
         "response": {"content": {"mimeType": "application/octet-stream"}}},
    ]}}))
    (items / "dom-0001-user-20261130.jsonl").write_text(json.dumps(
        {"url": "https://site.test/home", "html": '<embed src="intro.swf" allowDomain="*"></embed>'}) + "\nnot json\n")
    (items / "storage.json").write_text('{"cookies": []}')
    assert flash.main([str(tmp_path / "har-browse")]) == 0
    out = capsys.readouterr().out
    assert "intro.swf" in out and "HAR 0001-user-20261130.har" in out
    assert "allowdomain=*" in out.lower() and "[DOM /home]" in out and "SUSPECTED-cross-site-flashing" in out


def test_no_har_is_not_no_flash(tmp_path, capsys):
    (tmp_path / "har-browse" / "items").mkdir(parents=True)
    assert flash.main([str(tmp_path / "har-browse")]) == 4
    cap = capsys.readouterr()
    assert "no Flash content" not in cap.out and "no HAR file" in cap.err


def test_flash_tests_evidence_reads_the_har():
    from wstg import catalog
    ev = catalog.load().evidence["flash-tests"]
    assert ev.kind == "auto" and ev.passive and ev.inputs == ("har-browse",)
    assert ev.argv == ("wstg-flash", "{ev:har-browse}")
