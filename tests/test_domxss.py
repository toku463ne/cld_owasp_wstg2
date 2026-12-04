"""DOM-XSS probe (WSTG-CLNT-01/02 step 2) with an injected browser driver."""
from __future__ import annotations

import pathlib

from wstg import domxss as d


def _katana(tmp_path, base, *paths):
    kat = tmp_path / "katana"
    kat.mkdir()
    kat.joinpath("katana.txt").write_text("\n".join(f"{base}{p}" for p in paths) + "\n")
    return str(kat)


def test_candidates_cover_fragment_and_params(tmp_path):
    base = "http://site.test"
    kat = _katana(tmp_path, base, "/page?q=1&p=2", "/other")
    cands = d.candidates(base, pathlib.Path(kat))
    wheres = {(c.where, c.url.split("//", 1)[1].split("/", 1)[1].split("?")[0]) for c in cands}
    assert ("fragment", "page") in wheres and ("param:q", "page") in wheres and ("param:p", "page") in wheres
    assert ("fragment", "other") in wheres


def test_offsite_pages_are_dropped(tmp_path):
    base = "http://site.test"
    kat = _katana(tmp_path, base, "/ok", "http://evil.test/x")
    urls = {c.url for c in d.candidates(base, pathlib.Path(kat))}
    assert not any("evil.test" in u for u in urls)


def _args(tmp_path, base, **extra):
    kat = _katana(tmp_path, base, "/page?q=1")
    ns = type("NS", (), {})()
    ns.base, ns.katana, ns.har = base + "/", kat, None
    ns.list, ns.request, ns.all = False, [], True
    ns.max, ns.proxy, ns.pause, ns.stop_file, ns.agree = 15, "", 0, None, True
    for k, v in extra.items():
        setattr(ns, k, v)
    return ns


def test_fires_when_payload_executes(tmp_path, capsys):
    """A driver that reports the marker fired on a fragment payload -> SUSPECTED-dom-xss."""
    def drive(url, state, proxy, timeout_ms=0):
        return {"fired": "#" in url and "onerror" in url, "error": ""}
    assert d.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "SUSPECTED-dom-xss" in out and "payload executed" in out


def test_clean_when_nothing_fires(tmp_path, capsys):
    def drive(url, state, proxy, timeout_ms=0):
        return {"fired": False, "error": ""}
    assert d.run(_args(tmp_path, "http://site.test"), drive=drive) == 0
    out = capsys.readouterr().out
    assert "=> clean" in out and "SUSPECTED-dom-xss" not in out


def test_all_errors_report_unknown(tmp_path, capsys):
    def drive(url, state, proxy, timeout_ms=0):
        return {"fired": False, "error": "Playwright not installed"}
    assert d.run(_args(tmp_path, "http://site.test"), drive=drive) == 4
    assert "every load errored" in capsys.readouterr().err


def test_agree_required(tmp_path, capsys):
    assert d.run(_args(tmp_path, "http://site.test", agree=False), drive=lambda *a, **k: {"fired": False}) == 2
    assert "pass --agree" in capsys.readouterr().err


def test_list_sends_nothing(tmp_path, capsys):
    ns = _args(tmp_path, "http://site.test")
    ns.list = True
    assert d.run(ns, drive=lambda *a, **k: {"fired": True}) == 0
    out = capsys.readouterr().out
    assert "fragment" in out and "SUSPECTED" not in out


def test_static_assets_are_skipped_and_params_come_first(tmp_path):
    base = "http://site.test"
    # The crawl lists static assets first, then a plain page, then a parameterised one.
    kat = _katana(tmp_path, base, "/a.js", "/style.css", "/logo.png",
                  "/fonts/x.woff2", "/about", "/search?q=1")
    pages = d._pages_from_katana(base, pathlib.Path(kat), d.MAX_PAGES)
    assert not any(p.endswith((".js", ".css", ".png", ".woff2")) for p in pages)
    # The parameterised page is kept ahead of the plain pages (after the origin root).
    assert pages[0].endswith("/")                      # origin root is always first
    assert "/search?q=1" in pages[1]                   # then the parameterised page
    # With a cap of 2 the parameterised page survives even though it was crawled last.
    small = d._pages_from_katana(base, pathlib.Path(kat), 2)
    assert any("/search?q=1" in p for p in small)


# ---- one browser for the whole run (the timeout fix) ------------------------------


class _FakePage:
    def __init__(self, store):
        self.store = store
        self._last = ""

    def on(self, *a, **k):
        pass

    def goto(self, url, **k):
        self.store["loads"] += 1
        self._last = url

    def wait_for_timeout(self, *a, **k):
        pass

    def evaluate(self, expr):
        # nothing fires, so every payload of every target runs through the one browser
        return 0


class _FakeCtx:
    def __init__(self, store):
        self.store = store

    def add_init_script(self, *a, **k):
        pass

    def new_page(self):
        return _FakePage(self.store)

    def close(self):
        self.store["closed"] += 1


class _FakeBrowser:
    def __init__(self, store):
        self.store = store

    def new_context(self, **k):
        return _FakeCtx(self.store)

    def close(self):
        pass


class _FakeChromium:
    def __init__(self, store):
        self.store = store

    def launch(self, **k):
        self.store["launches"] += 1
        return _FakeBrowser(self.store)


class _FakePW:
    def __init__(self, store):
        self.chromium = _FakeChromium(store)

    def stop(self):
        pass


def _fake_factory(store):
    def factory():
        class _Starter:
            def start(self_inner):
                return _FakePW(store)
        return _Starter()
    return factory


def test_default_driver_reuses_one_browser_for_every_load(tmp_path, monkeypatch, capsys):
    # Several targets x five payloads must launch chromium ONCE, not once per load:
    # the per-load launch is what timed the real collection out.
    base = "http://site.test"
    ns = _args(tmp_path, base)
    kat = tmp_path / "katana2"
    kat.mkdir()
    kat.joinpath("katana.txt").write_text(f"{base}/page?q=1&p=2\n{base}/other\n")
    ns.katana = str(kat)
    store = {"launches": 0, "loads": 0, "closed": 0}
    monkeypatch.setattr(d, "_sync_playwright", lambda: _fake_factory(store))
    assert d.run(ns) == 0                       # default driver -> pooled session
    assert store["launches"] == 1               # exactly one browser for the whole run
    assert store["loads"] == 25                  # 5 targets x 5 payloads, all through it
    assert store["closed"] == 1                  # the session is torn down once
    assert "=> clean" in capsys.readouterr().out


def test_browser_session_reports_error_when_playwright_missing():
    def boom():
        raise ImportError("no playwright")
    import wstg.domxss as mod
    orig = mod._sync_playwright
    mod._sync_playwright = boom
    try:
        with mod._browser_session("", None) as drive:
            r = drive("http://site.test/#x")
    finally:
        mod._sync_playwright = orig
    assert r["error"] and not r["fired"]
