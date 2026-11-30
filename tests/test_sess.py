"""SESS scenarios: auto-run steps read collected cookie and crawl evidence."""
import pytest

from wstg import evidence as evmod
from wstg import targets as tm

from test_conf import BASE, page, put


@pytest.fixture
def site(db, cfg):
    tm.create(db, cfg, "example.com", "domain")
    return tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")


@pytest.fixture
def store(cfg, db):
    return evmod.Store(cfg, db)


SAMPLES = (
    "HTTP/1.1 200 OK\r\n"
    "Set-Cookie: SESSIONID=abc123secret; Path=/; HttpOnly\r\n"
    "Set-Cookie: CSRF=zz; Path=/; Secure; HttpOnly; SameSite=Lax\r\n"
    "\r\n"
    "HTTP/1.1 200 OK\r\n"
    "Set-Cookie: SESSIONID=def456secret; Path=/; HttpOnly\r\n"
    "\r\n")


def test_sess01_lists_cookies_with_value_masked(admin_client, store, site):
    put(store, site, "session-token-samples", {"stdout.txt": SAMPLES})
    s1 = page(admin_client, "WSTG-SESS-01").split("Step 1")[1].split("Step 2")[0]
    assert "SESSIONID=&lt;value&gt;" in s1 or "SESSIONID=<value>" in s1
    assert "abc123secret" not in s1               # the real value is masked


def test_sess02_flags_missing_cookie_attributes(admin_client, store, site):
    put(store, site, "session-token-samples", {"stdout.txt": SAMPLES})
    s1 = page(admin_client, "WSTG-SESS-02").split("Step 1")[1].split("Step 2")[0]
    assert "SESSIONID: MISSING Secure,SameSite" in s1
    assert "CSRF: Secure,HttpOnly,SameSite present" in s1


def test_sess04_finds_token_in_url_and_error_body(admin_client, store, site):
    put(store, site, "katana-crawl", {"katana.txt": f"{BASE}/home?jsessionid=TOPSECRET&x=1\n"})
    put(store, site, "site-assets", {"site/app.js": "const t = localStorage.getItem('authToken')"})
    put(store, site, "http-404", {"body.html": "Error: PHPSESSID leaked in trace"})
    p = page(admin_client, "WSTG-SESS-04")
    s1 = p.split("Step 1")[1].split("Step 2")[0]
    assert "jsessionid=&lt;value&gt;" in s1 or "jsessionid=<value>" in s1
    assert "TOPSECRET" not in s1
    # Step 2 is the HAR urls check (no HAR evidence here); the 404-body check is now Step 3.
    s3 = p.split("Step 3")[1].split("Step 4")[0]
    assert "PHPSESSID" in s3


@pytest.mark.parametrize("tid", [f"WSTG-SESS-{n:02d}" for n in range(1, 10)])
def test_every_sess_page_renders(admin_client, site, tid):
    assert page(admin_client, tid).count("Step 1") >= 1


def test_sess04_prompt_has_masked_har_views_and_storage_summary(admin_client, store, site):
    import json
    secret = "TOPSECRETsessionVALUE99"
    har_doc = {"log": {"entries": [
        {"request": {"method": "GET", "url": f"{BASE}/home?sid={secret}", "headers": [],
                     "cookies": [{"name": "SESSIONID", "value": secret}]},
         "response": {"status": 200, "headers": [], "content": {"text": "ok"}}}]}}
    state = {"cookies": [{"name": "SESSIONID", "value": secret, "domain": "www.example.com", "path": "/",
                          "secure": True, "httpOnly": True, "sameSite": "Lax"}],
             "origins": [{"origin": BASE, "localStorage": [{"name": "auth_token", "value": secret}]}]}
    store.add_file(site, "har-browse", json.dumps(har_doc).encode(), "user-20260101-1200.har", "", "admin")
    store.add_file(site, "har-browse", json.dumps(state).encode(), "storage-state-user-20260101-1200.json", "", "admin")
    p = page(admin_client, "WSTG-SESS-04")
    prompt = p[p.index('id="ai-prompt"'):]
    assert "TOKEN-IN-URL" in prompt                        # step 2 (wstg-har urls) output is included
    assert "STORAGE-TOKEN localStorage[auth_token]" in prompt   # step 4 (wstg-har expose)
    assert "browser storage state" in prompt and "cookie SESSIONID" in prompt
    assert "SENSITIVE" in prompt
    assert secret not in prompt                            # never a raw value
    assert "session-exposure-tests" not in p               # the manual evidence is gone


def test_sess05_csrf_posture_runs_from_the_har_and_goes_into_the_prompt(admin_client, store, site):
    import json
    secret = "TOPSECRETsessionVALUE99"
    har_doc = {"log": {"entries": [
        {"request": {"method": "GET", "url": f"{BASE}/home", "headers": [],
                     "cookies": [{"name": "SESSIONID", "value": secret}]},
         "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": f"SESSIONID={secret}; HttpOnly"}]}},
        {"request": {"method": "POST", "url": f"{BASE}/profile", "headers": [],
                     "cookies": [{"name": "SESSIONID", "value": secret}],
                     "postData": {"mimeType": "application/x-www-form-urlencoded",
                                  "params": [{"name": "name", "value": "x"}]}},
         "response": {"status": 302, "headers": []}}]}}
    store.add_file(site, "har-browse", json.dumps(har_doc).encode(), "user-20260101-1200.har", "", "admin")
    p = page(admin_client, "WSTG-SESS-05")
    s2 = p.split("Step 2")[1].split("Step 3")[0]
    assert "CSRF-LIKELY" in s2 and "POST /profile" in s2
    prompt = p[p.index('id="ai-prompt"'):]
    assert "CSRF-LIKELY" in prompt
    assert secret not in prompt
    assert "csrf-tests" not in p


def test_evidence_page_names_the_input_to_fix(admin_client, store, site):
    url = "/t/www.example.com/evidence/logout-replay"
    html = admin_client.get(url).get_data(as_text=True)
    assert "Depends on" in html and 'href="/t/www.example.com/evidence/har-logout"' in html
    assert "not collected" in html
    store.add_file(site, "har-logout", b'{"log": {"entries": []}}', "logout-20260101-1200.har", "", "admin")
    tmp = store.begin(site, "logout-replay")
    (tmp / "stdout.txt").write_text("# logout invalidation check\n")
    (tmp / "stderr.txt").write_text("input missing: evidence har-logout has no HAR with a logout\n")
    store.commit(site, "logout-replay", tmp, source="auto", actor="worker", status="failed",
                 summary="failed: exit code 3",
                 items=[evmod.Item("text", "stdout.txt", "", 0, caption="stdout"),
                        evmod.Item("text", "stderr.txt", "", 0, caption="stderr")])
    html = admin_client.get(url).get_data(as_text=True)
    assert "logout-20260101-1200.har" in html              # what har-logout holds now
    assert "This collection reads:" in html
    assert "input missing: evidence har-logout" in html


def test_evidence_page_shows_copyable_uv_run_commands(admin_client, store, site):
    store.add_file(site, "har-timeout", b'{"log": {"entries": []}}', "timeout-20260101-1200.har", "", "admin")
    html = admin_client.get("/t/www.example.com/evidence/session-timeout").get_data(as_text=True)
    assert "uv run wstg-sess --timeout --base https://www.example.com/ --har " in html
    assert "/har-timeout/v" in html                              # the input folder is filled in
    assert "{ev:" not in html.split("Run it by hand")[1].split("</pre>")[0]
    assert "uv run wstg collect www.example.com --evidence session-timeout --force --run" in html
    # evidence that writes files under {out} gets only the collect command
    html = admin_client.get("/t/www.example.com/evidence/http-root-https").get_data(as_text=True)
    assert "Run it by hand" not in html and "--evidence http-root-https --force --run" in html


def test_auto_tab_lists_capture_dependent_evidence_apart(admin_client, store, site):
    html = admin_client.get("/t/www.example.com/auto").get_data(as_text=True)
    after = html.split('id="after-capture"')[1]
    bulk = html.split('id="after-capture"')[0]
    for eid, role in [("session-timeout", "timeout"), ("logout-replay", "logout"),
                      ("session-reissue", "user"), ("session-error-probes", "user")]:
        assert f"<code class=\"muted\">{eid}</code>" in after
        assert f"<code class=\"muted\">{eid}</code>" not in bulk
    assert "uv run wstg capture www.example.com --role timeout" in after
    assert "waiting" in after
    assert html.count('id="after-capture"') == 1           # the table is in the page body only
    store.add_file(site, "har-logout", b'{"log": {"entries": []}}', "logout-20260101-1200.har", "", "admin")
    after = admin_client.get("/t/www.example.com/auto").get_data(as_text=True).split('id="after-capture"')[1]
    assert "ready: har-logout has the logout capture" in after
    assert 'href="/t/www.example.com/evidence/har-timeout"' in after
    page = admin_client.get("/t/www.example.com/evidence/session-timeout").get_data(as_text=True)
    assert "Needs the shared browser capture" in page


def test_sess09_reuses_cookie_attributes_and_measured_timeouts(admin_client, store, site):
    put(store, site, "session-timeout", {"stdout.txt": "- check after 5 min idle: still accepted\n"
                                                       "# idle timeout: between 10 min and 15 min (server-side) [OK]\n"
                                                       "# absolute timeout: not measured\n"})
    p = page(admin_client, "WSTG-SESS-09")
    s3 = p.split("Step 3")[1].split("Step 4")[0]
    assert "idle timeout: between 10 min and 15 min" in s3 and "check after 5 min" not in s3
    prompt = p[p.index('id="ai-prompt"'):]
    assert "binding to the device or network" in prompt
