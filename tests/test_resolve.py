"""The origin-direct resolve seam and its wiring into tags, the scope and the runner."""

import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from wstg import entrypoints as epmod

from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import resolve as resmod
from wstg import runner as rmod
from wstg import tags as tagmod
from wstg import targets as tm

PY = sys.executable


# ---- resolve.py (the seam) ------------------------------------------------

def test_parse_and_entry():
    assert resmod.parse("www.example.com:443:203.0.113.9") == {("www.example.com", 443): "203.0.113.9"}
    assert resmod.parse("H.Example.com:8443:198.51.100.7") == {("h.example.com", 8443): "198.51.100.7"}
    assert resmod.parse("h:443:[2001:db8::1]") == {("h", 443): "2001:db8::1"}
    # several entries, newlines, a leading '+', and bad entries skipped
    assert resmod.parse("+a:1:203.0.113.1\nb:2:bogus,c:3:203.0.113.3") == \
        {("a", 1): "203.0.113.1", ("c", 3): "203.0.113.3"}
    assert resmod.parse("") == {}
    assert resmod.entry("WWW.Example.com", 443, "203.0.113.9") == "www.example.com:443:203.0.113.9"
    assert resmod.entry("h", 443, "2001:db8::1") == "h:443:[2001:db8::1]"


def test_parse_origin():
    assert tagmod.parse_origin("203.0.113.9") == ("203.0.113.9", None)
    assert tagmod.parse_origin("203.0.113.9:8443") == ("203.0.113.9", 8443)
    assert tagmod.parse_origin("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert tagmod.parse_origin("2001:db8::1") == ("2001:db8::1", None)
    assert tagmod.parse_origin("") == ("", None)
    for bad in ("not-an-ip", "203.0.113.9:0", "203.0.113.9:99999", "[2001:db8::1"):
        with pytest.raises(tagmod.TagError):
            tagmod.parse_origin(bad)


def test_the_connection_goes_to_the_override_ip_but_host_stays_the_fqdn():
    """The crux of the origin-direct run: a request to http://origin.example.test:PORT/ reaches
    the loopback server (the override IP) while the Host header is still the host name."""
    seen = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["host"] = self.headers.get("Host")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # origin.example.test does not resolve; only the override lets the request connect.
        assert resmod.install(f"origin.example.test:{port}:127.0.0.1")
        ans = epmod.fetch(f"http://origin.example.test:{port}/")
        assert ans.status == 200
        assert seen["host"] == f"origin.example.test:{port}"      # host name kept, IP changed
    finally:
        resmod.install("")
        srv.shutdown()


def test_install_rewrites_only_the_named_host():
    try:
        assert resmod.install("origin.example.test:443:203.0.113.9")
        assert resmod.active() == {("origin.example.test", 443): "203.0.113.9"}
        # The patched resolver returns the override IP for the host, via the real resolver on the IP.
        got = {ai[4][0] for ai in socket.getaddrinfo("origin.example.test", 443)}
        assert got == {"203.0.113.9"}
        # Any other host still resolves normally (loopback here).
        assert {ai[4][0] for ai in socket.getaddrinfo("127.0.0.1", 80)} == {"127.0.0.1"}
        # Empty spec clears the patch and restores the real resolver.
        assert not resmod.install("")
        assert socket.getaddrinfo is resmod._original
    finally:
        resmod.install("")


# ---- scope authorization --------------------------------------------------

@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="C", valid_from="2000-01-01",
                    valid_until="2099-12-31", origin_ips="203.0.113.9 203.0.113.10", actor="test")
    return t


def test_scope_stores_and_authorizes_origin_ips(db, cfg, site):
    scope = tm.get_scope(db, site)
    assert scope.origin_ips == ("203.0.113.9", "203.0.113.10")
    assert scope.origin_authorized("203.0.113.9")
    assert not scope.origin_authorized("203.0.113.11")
    assert not scope.origin_authorized("nonsense")
    with pytest.raises(tm.TargetError, match="not an IP"):
        tm.update_scope(db, site, allowed_hosts="www.example.com", allowed_ports="443",
                        base_url="https://www.example.com", authorization_ref="C",
                        valid_from="2000-01-01", valid_until="2099-12-31", origin_ips="bad", actor="t")


def test_origin_ips_only_for_fqdn(db, cfg):
    d = tm.create(db, cfg, "example.com", "domain")
    with pytest.raises(tm.TargetError, match="only an FQDN"):
        tm.update_scope(db, d, allowed_hosts="", allowed_ports="", base_url="", authorization_ref="C",
                        valid_from="2000-01-01", valid_until="2099-12-31", origin_ips="203.0.113.9", actor="t")


def test_set_origin_requires_authorized_ip(db, cfg, site):
    tagmod.create(db, site, "cf-on-origin", "t")
    scope = tm.get_scope(db, site)
    with pytest.raises(tagmod.TagError, match="not an authorized origin IP"):
        tagmod.set_origin(db, site, "cf-on-origin", "203.0.113.99", set(scope.origin_ips), "t")
    stored = tagmod.set_origin(db, site, "cf-on-origin", "203.0.113.9:8443", set(scope.origin_ips), "t")
    assert stored == "203.0.113.9:8443"
    assert tagmod.get(db, site, "cf-on-origin")["origin"] == "203.0.113.9:8443"
    # clearing
    assert tagmod.set_origin(db, site, "cf-on-origin", "", set(scope.origin_ips), "t") == ""
    assert tagmod.get(db, site, "cf-on-origin")["origin"] == ""


# ---- runner wiring --------------------------------------------------------

def _runner(cfg, db, *evs):
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={e.id: e for e in evs})
    return rmod.Runner(cfg, db, cat, evmod.Store(cfg, db))


def _ev(eid, argv, passive=False, **kw):
    return catmod.Evidence(id=eid, title=eid, target_type="fqdn", kind="auto", level="light",
                           passive=passive, argv=tuple(argv), **kw)


def test_origin_resolve_builds_the_spec_for_the_selected_tag(db, cfg, site):
    r = _runner(cfg, db)
    store = r.store
    tagmod.create(db, site, "cf-on-origin", "t")
    store.select_tag(site, "cf-on-origin", "t")
    scope = tm.get_scope(db, site)
    assert tagmod.set_origin(db, site, "cf-on-origin", "203.0.113.9", set(scope.origin_ips), "t")
    assert r.origin_resolve(site, scope) == "www.example.com:443:203.0.113.9"
    # env() carries it as WSTG_RESOLVE
    assert r.env(resolve="www.example.com:443:203.0.113.9")[resmod.ENV] == "www.example.com:443:203.0.113.9"
    assert resmod.ENV not in r.env()


def test_origin_resolve_refuses_an_unauthorized_ip(db, cfg, site):
    r = _runner(cfg, db)
    tagmod.create(db, site, "cf-on-origin", "t")
    r.store.select_tag(site, "cf-on-origin", "t")
    # Set the origin while authorized, then remove it from the scope: the run must refuse.
    scope = tm.get_scope(db, site)
    tagmod.set_origin(db, site, "cf-on-origin", "203.0.113.9", set(scope.origin_ips), "t")
    tm.update_scope(db, site, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="C", valid_from="2000-01-01",
                    valid_until="2099-12-31", origin_ips="", actor="t")
    with pytest.raises(tm.ScopeError, match="not an authorized origin IP"):
        r.origin_resolve(site, tm.get_scope(db, site))


def test_collect_sets_wstg_resolve_and_records_it(db, cfg, site):
    # A tool that prints the resolve override it was given; the run must pass it in the env
    # and record it on the version meta.
    code = f"import os; print(os.environ.get('{resmod.ENV}', 'NONE'))"
    r = _runner(cfg, db, _ev("probe", [PY, "-c", code, "https://www.example.com/"]))
    store = r.store
    tagmod.create(db, site, "cf-on-origin", "t")
    store.select_tag(site, "cf-on-origin", "t")
    scope = tm.get_scope(db, site)
    tagmod.set_origin(db, site, "cf-on-origin", "203.0.113.9", set(scope.origin_ips), "t")
    out = r.collect(site, r.cat.evidence["probe"])
    assert out.status == "complete"
    v = store.load(site.name, "probe")
    assert "www.example.com:443:203.0.113.9" in (v.path / "stdout.txt").read_text()
    assert v.meta["resolve"] == "www.example.com:443:203.0.113.9"


def test_collect_without_origin_leaves_resolve_unset(db, cfg, site):
    code = f"import os; print(os.environ.get('{resmod.ENV}', 'NONE'))"
    r = _runner(cfg, db, _ev("probe", [PY, "-c", code, "https://www.example.com/"]))
    tagmod.create(db, site, "plain", "t")
    r.store.select_tag(site, "plain", "t")       # no origin on this tag
    out = r.collect(site, r.cat.evidence["probe"])
    assert out.status == "complete"
    v = r.store.load(site.name, "probe")
    assert (v.path / "stdout.txt").read_text().strip() == "NONE"
    assert v.meta["resolve"] is None
