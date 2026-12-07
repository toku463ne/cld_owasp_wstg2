"""The session check of a ZAP 'session' plan (zap_session.py): rule coverage, observation,
judgement. No network: the fetch is a fake."""

import io
import json

from wstg import zap_session as zs
from wstg.entrypoints import Answer

URL = "https://www.example.com/myaccount"
MARKERS = {"logged_in": "Sign out", "logged_out": "SIGN IN", "login_page": URL}
LOGIN_PAGE = "<html><head><style>x{}</style></head><body>\n<h1>My Account</h1>\n<form>\n" \
             "<input name=user>\n<input type=password name=pin>\n<button>SIGN IN</button>\n</form>\n</body></html>"
ACCOUNT = "<html><body>\n<h1>My Account</h1>\n<p>Balance 1200</p>\n<a href=/logout>Sign out</a>\n</body></html>"
ACCOUNT_NO_MARKER = "<html><body>\n<h1>Mi cuenta</h1>\n<p>Saldo 1200</p>\n<p>Llamadas</p>\n</body></html>"


def fake(with_body, without_body=LOGIN_PAGE, with_status=200, with_location=""):
    def fetch(url, cookie=""):
        if cookie:
            return Answer(with_status, len(with_body), "text/html", with_location, with_body)
        return Answer(200, len(without_body), "text/html", "", without_body)
    return fetch


def state(fetch, markers=MARKERS):
    return zs.judge(zs.probe(URL, "SID=1", markers, fetch=fetch), markers)["state"]


def test_dead_cookie_shows_the_login_page():
    assert state(fake(LOGIN_PAGE)) == "logged-out"
    # without the logged-out marker: same login page as the anonymous answer
    assert state(fake(LOGIN_PAGE), {**MARKERS, "logged_out": ""}) == "logged-out"


def test_redirect_to_login_is_logged_out():
    assert state(fake("", with_status=302, with_location="https://www.example.com/eng/signin")) == "logged-out"


def test_live_cookie():
    assert state(fake(ACCOUNT)) == "logged-in"
    # a bad logged-in marker (another language): still told by the difference from the login page
    assert state(fake(ACCOUNT_NO_MARKER), {**MARKERS, "logged_in": "Google Chrome"}) == "logged-in"


def test_public_page_cannot_tell():
    public = "<html><body>\n<h1>Rates</h1>\n</body></html>"
    assert state(fake(public, without_body=public)) == "unknown"


def test_error_cannot_tell():
    def fetch(url, cookie=""):
        return Answer(None, error="timed out")
    assert state(fetch) == "unknown"


def test_volatile_tokens_do_not_make_two_login_pages_differ():
    a = LOGIN_PAGE.replace("<form>", "<form><input type=hidden value=9f8e7d6c5b4a3f2e1d0c>")
    b = LOGIN_PAGE.replace("<form>", "<form><input type=hidden value=0123456789abcdef0123>")
    assert zs.similarity(a, b) == 1.0


def test_observe_keeps_no_body_text():
    obs = zs.probe(URL, "SID=1", MARKERS, fetch=fake(ACCOUNT))
    text = json.dumps(obs)
    assert "Balance" not in text and "SID=1" not in text


PLAN = """
jobs:
  - type: replacer
    rules:
      - description: one
        url: "^http://www\\\\.example\\\\.com/.*"
        matchType: req_header
        matchString: Cookie
        replacementString: "${ZAP_SESSION_COOKIE}"
"""


def test_rule_gaps_find_the_https_hole():
    assert zs.rule_gaps(PLAN, [URL, "http://www.example.com/"]) == [URL]
    fixed = PLAN + """      - description: two
        url: "^https://www\\\\.example\\\\.com/.*"
        matchType: req_header
        matchString: Cookie
"""
    assert zs.rule_gaps(fixed, [URL]) == []
    assert zs.rule_gaps("jobs: []", [URL]) == [URL]                    # no replacer at all


def plan_row(login_page=URL):
    return {"plan": {"draft": {"auth": {"method": "session", "loginPageUrl": login_page,
                                        "logged_in_marker": "Sign out", "logged_out_marker": "SIGN IN"}}}}


def test_check_refuses_an_uncovered_url_without_traffic():
    sent = []
    res = zs.check(plan_row(), PLAN, "https://www.example.com", "SID=1", {},
                   _exec=lambda *a: sent.append(a))
    assert res["state"] == "logged-out" and "no Cookie replacer rule" in res["reasons"][0] and not sent


def test_check_end_to_end_with_a_fake_child():
    plan = PLAN.replace("^http://", "^https?://")
    seen = {}

    def child(url, cookie, markers, env):
        seen.update(url=url, cookie=cookie, markers=markers, env=env)
        return zs.probe(url, cookie, markers, fetch=fake(ACCOUNT))
    res = zs.check(plan_row(), plan, "https://www.example.com", "SID=1", {"http_proxy": "http://127.0.0.1:3128"},
                   _exec=child)
    assert res["state"] == "logged-in" and res["url"] == URL
    assert seen["cookie"] == "SID=1" and seen["env"]["http_proxy"] == "http://127.0.0.1:3128"
    assert seen["markers"] == MARKERS
    # base URL when the plan has no login page
    assert zs.check(plan_row(""), plan, "https://www.example.com", "SID=1", {}, _exec=child)["url"] == \
        "https://www.example.com/"
    # the scope refuses: no request, cannot tell
    def refuse(u):
        raise ValueError("out of scope")
    res = zs.check(plan_row(), plan, "https://www.example.com", "SID=1", {}, scope_ok=refuse, _exec=child)
    assert res["state"] == "unknown" and "out of scope" in res["reasons"][0]


def test_child_entry_reads_the_cookie_from_stdin(monkeypatch, capsys):
    got = {}

    def fetch(url, cookie=""):
        got.setdefault("cookies", []).append(cookie)
        return Answer(200, 1, "text/html", "", ACCOUNT if cookie else LOGIN_PAGE)
    monkeypatch.setattr("wstg.entrypoints.fetch", fetch)
    monkeypatch.setattr("sys.stdin", io.StringIO("SID=abc\n"))
    assert zs.main(["probe", URL, json.dumps(MARKERS)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert got["cookies"] == ["SID=abc", ""] and out["with"]["in_marker"] and "SID=abc" not in json.dumps(out)
    assert zs.main(["nope"]) == 2


def test_logged_in_page_with_the_logged_out_text_is_logged_in():
    # a site that keeps "SIGN IN" in the header of the logged-in page too
    res = zs.judge(zs.probe(URL, "SID=1", MARKERS, fetch=fake(ACCOUNT + "\n<div hidden>SIGN IN</div>")), MARKERS)
    assert res["state"] == "logged-in" and "not reliable" in res["reasons"][0]
    assert "similarity" in res["reasons"][1] and "logged-out marker" in res["reasons"][1]


def test_marker_alone_decides_only_off_a_login_page():
    public = "<html><body>\n<h1>Rates</h1>\n</body></html>"
    assert state(fake(public + "\nSIGN IN", without_body=public + "\nSIGN IN")) == "logged-out"
    assert state(fake(public + "\nSign out", without_body=public)) == "logged-in"
