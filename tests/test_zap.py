"""ZAP Automation Framework plan: generation from evidence, AI answers, approval, report import, filters."""

import dataclasses
import json
from datetime import date, timedelta

import pytest
import yaml

from conftest import ADMIN_PW, GUEST_PW, csrf_of, login
from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import tags as tagmod
from wstg import targets as tm
from wstg import users
from wstg import zap_ai, zap_report, zapgen
from wstg.web import create_app

TEMPLATE = """# ZAP template (test)
# second comment line

env:
  contexts:
    - name: target
      urls: ["https://placeholder.test/"]
      includePaths: ["https://placeholder\\\\.test/.*"]
      excludePaths:
        - ".*\\\\.(png|css)$"
      technology:
        exclude: ["Db.Oracle"]
      authentication:
        method: "form"
        parameters:
          loginPageUrl: "https://placeholder.test/login"
        verification:
          method: "response"
          loggedInRegex: "x"
      sessionManagement:
        method: "cookie"
      users:
        - name: "scanuser"
          credentials: {username: "${ZAP_USER}", password: "${ZAP_PASS}"}
jobs:
  - type: spider
    parameters: {context: "target", user: "scanuser"}
  - type: alertFilter
    alertFilters:
      - ruleId: 10021
        newRisk: "False Positive"
        url: "https://placeholder\\\\.test/static/.*"
        urlRegex: true
  - type: report
    parameters: {template: "traditional-json-plus"}
"""

BASE = "https://www.example.com"
ANON_HTML = '<html><a href="/login">Login</a><a href="/about">About us</a></html>'
LOGIN_HTML = '<html><form><input name="email"><input type="password" name="password"><button>Sign in</button></form></html>'
AUTHED_HTML = '<html><a href="/account">My account</a><a href="/logout">Logout</a><a href="/orders">Order history</a></html>'


def entry(method, url, *, mime="", text="", params=None, resp_html="", headers=None):
    req = {"method": method, "url": url, "headers": headers or []}
    if mime or params:
        req["postData"] = {"mimeType": mime, "text": text, **({"params": params} if params else {})}
    resp = {"status": 200, "headers": [], "content": {"mimeType": "text/html" if resp_html else "application/json",
                                                       "text": resp_html}}
    return {"request": req, "response": resp}


def har(entries):
    return json.dumps({"log": {"entries": entries}})


def form_login_entries(extra_fields=(), body_extra=""):
    params = [{"name": "email", "value": "alice@example.com"}, {"name": "password", "value": "s3cret"},
              *[{"name": n, "value": v} for n, v in extra_fields]]
    return [
        entry("GET", f"{BASE}/login", resp_html=LOGIN_HTML),
        entry("POST", f"{BASE}/login", mime="application/x-www-form-urlencoded",
              text="email=alice%40example.com&password=s3cret" + body_extra, params=params,
              headers=[{"name": "Referer", "value": f"{BASE}/login"}]),
        entry("GET", f"{BASE}/account", resp_html=AUTHED_HTML),
        entry("GET", f"{BASE}/user/42/delete"),
        entry("GET", f"{BASE}/items?action=remove&id=7"),
    ]


@pytest.fixture
def world(cfg, db, tmp_path):
    tp = tmp_path / "zap-template.yaml"
    tp.write_text(TEMPLATE)
    cfg = dataclasses.replace(cfg, zap_template=str(tp))
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443", base_url=BASE,
                    authorization_ref="TEST-1", valid_from=(date.today() - timedelta(days=1)).isoformat(),
                    valid_until=(date.today() + timedelta(days=30)).isoformat(), actor="test")
    store = evmod.Store(cfg, db)

    def add(eid, files: dict, items=None):
        tmp = store.begin(t, eid)
        for rel, text in files.items():
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp / rel).write_text(text)
        its = items if items is not None else [evmod.Item("text", rel, "", 0) for rel in files]
        return store.commit(t, eid, tmp, source="auto", actor="test", summary="s", items=its)

    def add_har(user_entries, anon_entries=None):
        files = {"items/001-user-20260101-1200.har": har(user_entries)}
        if anon_entries is not None:
            files["items/002-anon-20260101-1300.har"] = har(anon_entries)
        return add("har-browse", files, [evmod.Item("file", k, "", 0) for k in files])

    add("whatweb", {"whatweb.json": json.dumps([{"target": BASE, "plugins": {
        "HTTPServer": {"os": ["Ubuntu Linux"], "string": ["nginx/1.18.0 (Ubuntu)"]},
        "PHP": {"version": ["8.1.2"]}, "Cookies": {"string": ["PHPSESSID"]}}}])})
    add("http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Powered-By: PHP/8.1.2\r\n"
                                          "Set-Cookie: PHPSESSID=abc; path=/\r\n"})
    add("katana-crawl", {"katana.txt": "\n".join([f"{BASE}/", f"{BASE}/logout", f"{BASE}/profile/123/edit",
                                                  f"{BASE}/newsletter/unsubscribe?u=5",
                                                  "https://other.example.net/logout"]) + "\n"})
    return {"cfg": cfg, "db": db, "t": t, "store": store, "add": add, "add_har": add_har}


# ---- scope -------------------------------------------------------------------------------

def test_include_paths_are_anchored_and_close_the_host(world):
    scope = tm.get_scope(world["db"], world["t"])
    urls, include = zapgen.scope_paths(scope, BASE)
    assert urls == [f"{BASE}/"]
    assert include == [r"^https://www\.example\.com/.*"]
    assert zapgen.in_scope(f"{BASE}/a", include)
    assert not zapgen.in_scope("https://www.example.com.attacker.test/", include)
    assert not zapgen.in_scope("https://www.example.com:8443/", include)
    assert not zapgen.in_scope("http://www.example.com/", include)


def test_scope_wildcard_and_ports():
    scope = tm.Scope(allowed_hosts=("*.example.com",), allowed_ports=(80, 8443), base_url="http://a.example.com",
                     authorization_ref="x", valid_from="", valid_until="", updated_at="", updated_by="")
    _, include = zapgen.scope_paths(scope, "http://a.example.com")
    assert include == [r"^http://[^/:@]+\.example\.com/.*", r"^https?://[^/:@]+\.example\.com:8443/.*"]
    assert zapgen.in_scope("https://b.example.com:8443/x", include)
    assert not zapgen.in_scope("http://a.example.com.attacker.test/", include)
    with pytest.raises(zapgen.ZapError):
        zapgen.scope_paths(scope, "https://a.example.com")        # 443 not allowed


def test_scope_problems_refuse_the_plan(world):
    db, t = world["db"], world["t"]
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443", base_url=BASE,
                    authorization_ref="", valid_from="", valid_until="", actor="test")
    with pytest.raises(zapgen.ZapError, match="scope record"):
        zapgen.build_draft(world["cfg"], db, world["store"], t)


# ---- technology --------------------------------------------------------------------------

def test_technology_from_whatweb_headers_and_rules(world):
    tables = zapgen.load_tables()
    fps, inputs, notes = zapgen.fingerprints(world["store"], world["t"])
    assert {"whatweb", "http-root-https"} <= set(inputs)
    assert any("nmap" in n for n in notes) and any("retire" in n for n in notes)
    plan = zapgen.tech_plan(zapgen.detect(fps, tables["tech"]), tables["tech"])
    assert {"Language.PHP", "OS.Linux"} <= set(plan["detected"])
    # OS is exclusive: Linux rules out Windows and macOS; IIS and ASP need Windows.
    for name in ("OS.Windows", "OS.MacOS", "WS.IIS", "Language.ASP"):
        assert name in plan["exclude"], name
    # A detected technology and the never-excluded ones are kept; databases stay unknown.
    assert "Language.PHP" not in plan["exclude"] and "SCM.Git" not in plan["exclude"]
    assert "Db.MySQL" in plan["unknown"] and "Db.Oracle" in plan["unknown"]


def test_nothing_is_excluded_without_evidence():
    tables = zapgen.load_tables()
    plan = zapgen.tech_plan({}, tables["tech"])
    assert plan["exclude"] == {}


def test_retire_result_is_read_when_present(world):
    world["add"]("site-assets", {"retire-site.json": json.dumps(
        {"data": [{"file": "a.js", "results": [{"component": "jquery", "version": "1.8.1"}]}]})})
    fps, inputs, notes = zapgen.fingerprints(world["store"], world["t"])
    assert ("retire (site-assets)", "jquery 1.8.1") in fps
    assert not any("retire" in n for n in notes)


def test_tables_are_valid():
    assert zapgen.check_tables(zapgen.load_tables()) == []


# ---- exclusions --------------------------------------------------------------------------

def test_exclusion_candidates_from_crawl_and_har(world):
    world["add_har"](form_login_entries())
    scope = tm.get_scope(world["db"], world["t"])
    _, include = zapgen.scope_paths(scope, BASE)
    urls, inputs = zapgen.evidence_urls(world["store"], world["t"], include)
    assert all("other.example.net" not in u for _, u in urls)      # out of scope: never listed
    pats = [x["pattern"] for x in zapgen.exclusion_candidates(urls, zapgen.load_tables()["exclude"]["patterns"])]
    assert r"^https://www\.example\.com/logout(\?.*)?$" in pats
    assert r"^https://www\.example\.com/user/[^/]+/delete(\?.*)?$" in pats
    assert r"^https://www\.example\.com/items\?(.*&)?action=remove(&.*)?$" in pats
    assert any("unsubscribe" in p for p in pats)
    assert not any("profile" in p for p in pats)
    import re
    assert re.match(pats[0], f"{BASE}/logout?next=/")


# ---- login -------------------------------------------------------------------------------

def _login(world):
    scope = tm.get_scope(world["db"], world["t"])
    _, include = zapgen.scope_paths(scope, BASE)
    return zapgen.login_plan(world["store"], world["t"], BASE, include, zapgen.load_tables())


def test_form_login_body_template_and_markers(world):
    world["add_har"](form_login_entries(), [entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    a = _login(world)
    assert a["method"] == "form"
    assert a["loginRequestUrl"] == f"{BASE}/login" and a["loginPageUrl"] == f"{BASE}/login"
    assert a["loginRequestBody"] == "email={%username%}&password={%password%}"
    assert "s3cret" not in json.dumps(a) and "alice" not in a["loginRequestBody"]
    assert a["logged_in_marker"] == "Logout"
    assert "Order history" in a["logged_in"] and "About us" not in a["logged_in"]
    assert a["logged_out_marker"] == 'name="password"'
    assert a["warnings"] == []


def test_csrf_field_switches_to_browser(world):
    world["add_har"](form_login_entries([("csrf_token", "abcdef0123")]))
    a = _login(world)
    assert a["method"] == "browser"
    assert any("CSRF-like field (csrf_token)" in w for w in a["warnings"])


def test_mfa_and_captcha_warn(world):
    entries = form_login_entries([("g-recaptcha-response", "x")])
    entries.insert(2, entry("POST", f"{BASE}/mfa", mime="application/x-www-form-urlencoded", text="otp=123456",
                            params=[{"name": "otp", "value": "123456"}]))
    world["add_har"](entries)
    a = _login(world)
    assert a["method"] == "browser"
    assert any("second factor (otp)" in w for w in a["warnings"])
    assert any("CAPTCHA" in w for w in a["warnings"])


def test_json_login(world):
    world["add_har"]([entry("POST", f"{BASE}/api/login", mime="application/json",
                            text=json.dumps({"user": {"email": "a@example.com", "password": "p"}, "remember": True}))])
    a = _login(world)
    assert a["method"] == "json"
    assert json.loads(a["loginRequestBody"]) == {"user": {"email": "{%username%}", "password": "{%password%}"},
                                                 "remember": True}


def test_no_logged_in_capture_means_no_login(world):
    world["add_har"]([entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    a = _login(world)
    assert a["method"] == "browser" and "no login request" in a["warnings"][0]


# ---- rendering ---------------------------------------------------------------------------

def test_render_fills_the_template(world):
    world["add_har"](form_login_entries(), [entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    draft = zapgen.build_draft(world["cfg"], world["db"], world["store"], world["t"])
    text = zapgen.render(draft, TEMPLATE, now="2026-12-06 00:00 UTC")
    assert text.startswith("# ZAP template (test)\n# second comment line\n\n# Generated by wstg zap-gen")
    doc = yaml.safe_load(text)
    ctx = doc["env"]["contexts"][0]
    assert ctx["urls"] == [f"{BASE}/"] and ctx["includePaths"] == [r"^https://www\.example\.com/.*"]
    assert ctx["excludePaths"][0] == r".*\.(png|css)$"                         # template entries kept
    assert r"^https://www\.example\.com/logout(\?.*)?$" in ctx["excludePaths"]
    assert "OS.Windows" in ctx["technology"]["exclude"] and "Db.Oracle" not in ctx["technology"]["exclude"]
    auth = ctx["authentication"]
    assert auth["method"] == "form"
    assert auth["parameters"]["loginRequestBody"] == "email={%username%}&password={%password%}"
    assert auth["verification"]["loggedInRegex"] == r"\QLogout\E"
    assert auth["verification"]["loggedOutRegex"] == r'\Qname="password"\E'
    assert not any(j["type"] == "alertFilter" for j in doc["jobs"])            # the template's example is dropped
    assert "placeholder" not in text.split("# Generated")[1]


def test_render_without_login_drops_users(world):
    draft = zapgen.build_draft(world["cfg"], world["db"], world["store"], world["t"])
    assert draft["auth"]["method"] == "none"
    doc = yaml.safe_load(zapgen.render(draft, TEMPLATE))
    ctx = doc["env"]["contexts"][0]
    assert "authentication" not in ctx and "users" not in ctx
    assert "user" not in doc["jobs"][0]["parameters"]


# ---- proposal, approval, download -------------------------------------------------------

def test_generate_approve_and_download(world):
    cfg, db, store, t = world["cfg"], world["db"], world["store"], world["t"]
    with pytest.raises(zapgen.ZapError, match="no approved"):
        zapgen.approved_yaml(db, t)
    p1 = zapgen.generate(cfg, db, store, t, "admin")
    old, label = zapgen.baseline(cfg, db, t)
    assert label.startswith("template")
    assert any(k == "add" for k, _ in zapgen.diff(old, p1["yaml"], label, "p"))
    with pytest.raises(zapgen.ZapError, match="changed"):
        zapgen.approve(db, t, p1["id"], "0" * 64, "admin")
    p2 = zapgen.generate(cfg, db, store, t, "admin")
    with pytest.raises(zapgen.ZapError, match="no longer"):
        zapgen.approve(db, t, p1["id"], p1["sha256"], "admin")
    zapgen.approve(db, t, p2["id"], p2["sha256"], "admin")
    text, row = zapgen.approved_yaml(db, t)
    assert row["id"] == p2["id"] and text == p2["yaml"]
    # A new proposal does not replace the approved plan.
    zapgen.generate(cfg, db, store, t, "admin")
    assert zapgen.approved_yaml(db, t)[1]["id"] == p2["id"]
    # A tampered plan is refused.
    db.connect().execute("UPDATE zap_configs SET yaml = yaml || '#x' WHERE id = ?", (p2["id"],))
    db.connect().commit()
    with pytest.raises(zapgen.ZapError, match="hash"):
        zapgen.approved_yaml(db, t)


def test_plans_are_per_tag(world):
    cfg, db, store, t = world["cfg"], world["db"], world["store"], world["t"]
    p = zapgen.generate(cfg, db, store, t, "admin")
    zapgen.approve(db, t, p["id"], p["sha256"], "admin")
    tagmod.create(db, t, "cf-on", "admin")
    store.select_tag(t, "cf-on", "admin")
    with pytest.raises(zapgen.ZapError, match="no approved"):
        zapgen.approved_yaml(db, t)


# ---- AI answers --------------------------------------------------------------------------

def test_plan_answer_is_validated_and_merged(world):
    cfg, db, store, t = world["cfg"], world["db"], world["store"], world["t"]
    world["add_har"](form_login_entries(), [entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    draft = zapgen.build_draft(cfg, db, store, t)
    prompt = zap_ai.plan_prompt(draft)
    assert "Do not write YAML" in prompt and f"{BASE}/profile/<id>/edit" in prompt
    answer = "```json\n" + json.dumps({"zap_plan": {
        "exclude_urls": [{"url": f"{BASE}/profile/<id>/edit", "reason": "changes the profile"},
                         {"url": "https://attacker.test/x", "reason": "?"}],
        "logged_in_marker": "Order history", "logged_out_marker": "Sign in",
        "technology": [{"zap": "Db.Oracle", "decision": "exclude", "reason": "MySQL stack"},
                       {"zap": "Language.PHP", "decision": "exclude", "reason": "wrong"}],
        "summary": "ok"}}) + "\n```"
    ans = zap_ai.save_plan_answer(cfg, db, store, t, answer, "admin")
    assert len(ans["exclude_urls"]) == 1 and len(ans["technology"]) == 1
    assert any("attacker.test" in r for r in ans["rejected"])
    assert any("Language.PHP" in r for r in ans["rejected"])
    row = zapgen.generate(cfg, db, store, t, "admin")
    ctx = yaml.safe_load(row["yaml"])["env"]["contexts"][0]
    assert r"^https://www\.example\.com/profile/[^/]+/edit(\?.*)?$" in ctx["excludePaths"]
    assert "Db.Oracle" in ctx["technology"]["exclude"] and "Language.PHP" not in ctx["technology"]["exclude"]
    assert ctx["authentication"]["verification"]["loggedInRegex"] == r"\QOrder history\E"
    assert "# AI answer merged: ok" in row["yaml"]


def test_plan_answer_without_json_is_refused(world):
    with pytest.raises(zap_ai.ZapAiError):
        zap_ai.save_plan_answer(world["cfg"], world["db"], world["store"], world["t"], "sure, here is YAML", "a")


# ---- report import -----------------------------------------------------------------------

def report_json(n_logged_out=0, n_ok=6, with_bodies=True):
    def inst(url, body, param=""):
        d = {"uri": url, "method": "GET", "param": param, "attack": "", "evidence": "x"}
        if with_bodies:
            d.update({"response-header": "HTTP/1.1 200 OK\r\nContent-Type: text/html", "response-body": body})
        return d
    insts = [inst(f"{BASE}/a{i}", AUTHED_HTML) for i in range(n_ok)] + \
            [inst(f"{BASE}/b{i}", LOGIN_HTML) for i in range(n_logged_out)]
    return json.dumps({"@programName": "ZAP", "@version": "2.16.0", "@generated": "Sat, 5 Dec 2026", "site": [{
        "@name": BASE, "alerts": [
            {"pluginid": "10021", "name": "X-Content-Type-Options Header Missing", "riskdesc": "Low (Medium)",
             "tags": {"OWASP_2021_A05": "u", "WSTG-v42-CONF-07": "u"}, "instances": insts},
            {"pluginid": "40018", "name": "SQL Injection", "riskcode": "3", "confidence": "2",
             "tags": [{"tag": "WSTG-v42-INPV-05", "link": "u"}],
             "instances": [inst(f"{BASE}/search?q=1", AUTHED_HTML, "q")]}]}]}).encode()


def _approve_with_login(world):
    world["add_har"](form_login_entries(), [entry("GET", f"{BASE}/", resp_html=ANON_HTML)])
    p = zapgen.generate(world["cfg"], world["db"], world["store"], world["t"], "admin")
    zapgen.approve(world["db"], world["t"], p["id"], p["sha256"], "admin")


def test_report_import_links_wstg_and_keeps_the_file(world):
    db, store, t = world["db"], world["store"], world["t"]
    _approve_with_login(world)
    cat = catmod.load()
    rep = zap_report.import_report(db, store, cat, t, report_json(), "zap.json", "admin")
    assert rep["instances"] == 7 and rep["checked"] == 7 and rep["logged_out"] == 0 and rep["warnings"] == []
    v = store.load(t.name, "zap-report")
    assert v.version == rep["evidence_ver"] and v.items[0].name == "zap.json"
    by = zap_report.by_test(db, t)
    assert by["WSTG-CONF-07"]["alerts"] == 6 and by["WSTG-INPV-05"]["alerts"] == 1
    sqli = zap_report.alerts(db, rep["id"], "WSTG-INPV-05")[0]
    assert (sqli["risk"], sqli["confidence"], sqli["param"]) == ("High", "Medium", "q")


def test_report_warns_when_many_responses_are_logged_out(world):
    _approve_with_login(world)
    rep = zap_report.import_report(world["db"], world["store"], catmod.load(), world["t"],
                                   report_json(n_logged_out=4, n_ok=3), "zap.json", "admin")
    assert rep["logged_out"] == 4 and rep["checked"] == 8
    assert any("look logged out" in w for w in rep["warnings"])


def test_report_without_responses_says_it_could_not_check(world):
    rep = zap_report.import_report(world["db"], world["store"], catmod.load(), world["t"],
                                   report_json(with_bodies=False), "zap.json", "admin")
    assert any("traditional-json-plus" in w for w in rep["warnings"])


def test_not_a_report_is_refused(world):
    with pytest.raises(zap_report.ZapReportError):
        zap_report.parse(b'{"x": 1}')


def test_ai_alert_answer_is_a_draft_only(world):
    db, t = world["db"], world["t"]
    rep = zap_report.import_report(db, world["store"], catmod.load(), t, report_json(), "zap.json", "admin")
    a = zap_report.alerts(db, rep["id"])[0]
    assert "Answer with ONE" in zap_ai.alerts_prompt(db, t)
    res = zap_ai.save_alert_answer(db, t, json.dumps({"zap_alerts": [
        {"id": a["id"], "verdict": "false-positive", "reason": "static"}, {"id": 99999, "verdict": "confirmed"}]}),
        "admin")
    assert res["drafted"] == 1 and res["rejected"]
    b = zap_report.alert(db, t, a["id"])
    assert b["ai_verdict"] == "false-positive" and b["verdict"] == "-"
    assert zap_report.filters(db, t) == []
    with pytest.raises(zap_report.ZapReportError, match="false positive first"):
        zap_report.add_filter(db, t, rule_id=a["rule_id"], url_regex=zap_report.suggested_regex(a["url"]),
                              param=a["param"], reason="r", review_by="", actor="admin", alert_id=a["id"])


# ---- filters -----------------------------------------------------------------------------

def test_filter_checks():
    scope = tm.Scope(allowed_hosts=("www.example.com", "*.example.org"), allowed_ports=(443,), base_url=BASE,
                     authorization_ref="x", valid_from="", valid_until="", updated_at="", updated_by="")
    ok = zap_report.suggested_regex(f"{BASE}/static/app.js")
    assert ok == r"^https://www\.example\.com/static/app\.js(\?.*)?$"
    assert zap_report.check_filter("10021", ok, "", scope) == []
    assert zap_report.check_filter("10021", r"^https://a\.example\.org/api/v1/.*", "id", scope) == []
    bad = {
        ".*": "must start",
        r"https://www\.example\.com/.*": "must start",
        r"^https://www\.example\.com/.*": "too broad",
        r"^https://www\.example\.com/a.*": "too broad",
        r"^https://www.example.com/static/.*": "must start",          # dots must be escaped
        r"^https://www\.example\.com\.attacker\.test/static/.*": "not in the scope",
        r"^https://www\.example\.com/(static|api)/.*": "too broad",
        r"^https://www\.example\.com/static/x|.*": "alternation",
        r"^https://www\.example\.com/static/[": "does not compile",
    }
    for rx, why in bad.items():
        probs = zap_report.check_filter("10021", rx, "", scope)
        assert any(why in p for p in probs), (rx, probs)
    assert zap_report.check_filter("abc", ok, "", scope)
    assert zap_report.check_filter("1", r"^https://www\.example\.com/a(\?.*)?$", "", scope) == []   # one exact path


def test_filter_flow_counts_hits_and_expires(world):
    db, t = world["db"], world["t"]
    rep = zap_report.import_report(db, world["store"], catmod.load(), t, report_json(), "zap.json", "admin")
    a = zap_report.alerts(db, rep["id"], "WSTG-CONF-07")[0]
    zap_report.set_verdict(db, t, a["id"], "false-positive", "admin")
    with pytest.raises(zap_report.ZapReportError, match="does not match"):
        zap_report.add_filter(db, t, rule_id=a["rule_id"], url_regex=r"^https://www\.example\.com/zzz/.*",
                              param="", reason="r", review_by="", actor="admin", alert_id=a["id"])
    with pytest.raises(zap_report.ZapReportError, match="review date"):
        zap_report.add_filter(db, t, rule_id=a["rule_id"], url_regex=zap_report.suggested_regex(a["url"]),
                              param="", reason="r", review_by="2000-01-01", actor="admin", alert_id=a["id"])
    fid = zap_report.add_filter(db, t, rule_id=a["rule_id"], url_regex=zap_report.suggested_regex(a["url"]),
                                param="", reason="header set by the CDN", review_by="", actor="admin",
                                alert_id=a["id"])
    f = zap_report.filters(db, t)[0]
    assert f["id"] == fid and f["hits"] == 1 and f["in_plan"]
    assert f["review_by"] == (date.today() + timedelta(days=zap_report.FILTER_REVIEW_DAYS)).isoformat()
    row = zapgen.generate(world["cfg"], db, world["store"], t, "admin")
    jobs = yaml.safe_load(row["yaml"])["jobs"]
    flt = next(j for j in jobs if j["type"] == "alertFilter")["alertFilters"]
    assert flt == [{"ruleId": 10021, "newRisk": "False Positive", "url": f["url_regex"], "urlRegex": True}]
    assert [j["type"] for j in jobs][-1] == "report"                       # filters run before the report
    # Past its review date the filter leaves the plan.
    db.connect().execute("UPDATE zap_filters SET review_by = '2000-01-01' WHERE id = ?", (fid,))
    db.connect().commit()
    f = zap_report.filters(db, t)[0]
    assert f["expired"] and not f["in_plan"]
    row = zapgen.generate(world["cfg"], db, world["store"], t, "admin")
    assert not any(j["type"] == "alertFilter" for j in yaml.safe_load(row["yaml"])["jobs"])
    zap_report.extend_filter(db, t, fid, "", "admin")
    assert zap_report.filters(db, t)[0]["in_plan"]


# ---- web ---------------------------------------------------------------------------------

@pytest.fixture
def web(world):
    db = world["db"]
    users.add(db, "admin", ADMIN_PW, "admin", actor="test")
    users.add(db, "guest", GUEST_PW, "guest", actor="test")
    app = create_app(world["cfg"], db)
    app.config["TESTING"] = True
    admin, guest = app.test_client(), app.test_client()
    assert login(admin, "admin", ADMIN_PW).status_code == 302
    assert login(guest, "guest", GUEST_PW).status_code == 302
    return admin, guest


def test_web_flow(world, web):
    admin, guest = web
    base = "/t/www.example.com/tools/zap"
    assert admin.get(base).status_code == 200
    assert admin.get(base + "/approved.yaml").status_code == 302              # nothing approved yet
    tok = csrf_of(guest)
    assert guest.post(base + "/generate", data={"csrf": tok}).status_code == 403
    tok = csrf_of(admin)
    assert admin.post(base + "/generate", data={}).status_code == 400         # no CSRF token
    assert admin.post(base + "/generate", data={"csrf": tok}).status_code == 302
    prop = zapgen.current(world["db"], world["t"], "proposed")
    page = admin.get(base).get_data(as_text=True)
    assert f"Proposal #{prop['id']}" in page and 'class="d-add"' in page
    assert guest.post(base + "/approve", data={"csrf": csrf_of(guest), "config": prop["id"],
                                               "sha256": prop["sha256"]}).status_code == 403
    admin.post(base + "/approve", data={"csrf": tok, "config": prop["id"], "sha256": prop["sha256"]})
    r = guest.get(base + "/approved.yaml")
    assert r.status_code == 200 and r.get_data(as_text=True) == prop["yaml"]
    assert "attachment" in r.headers["Content-Disposition"]
    from io import BytesIO
    r = admin.post(base + "/report", data={"csrf": tok, "report": (BytesIO(report_json()), "zap.json")},
                   content_type="multipart/form-data")
    assert r.status_code == 302
    idx = admin.get("/t/www.example.com/").get_data(as_text=True)
    assert "ZAP 6/6" in idx
    page = admin.get("/t/www.example.com/wstg/WSTG-INPV-05").get_data(as_text=True)
    assert 'id="zap"' in page and "SQL Injection" in page
