from wstg import catalog as catmod
from wstg import db as dbmod
from wstg import evidence as evmod
from wstg import findings as fmod
from wstg import strixbrief as sb
from wstg import targets as tm


def _target(cfg, db):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="ENG-123",
                    valid_from="2026-01-01", valid_until="2026-12-31", actor="admin")
    return t, catmod.load(), evmod.Store(cfg, db)


def _add(store, t, eid, text, *, extra_file=None):
    """Add an auto evidence version: `text` as stdout, plus an optional named output file
    (the crawl is read from katana.txt, not stdout)."""
    tmp = store.begin(t, eid)
    (tmp / "stdout.txt").write_text(text)
    items = [evmod.Item("text", "stdout.txt", "", 0)]
    if extra_file:
        name, body = extra_file
        (tmp / name).write_text(body)
        items.append(evmod.Item("file", name, "", 0, name=name))
    return store.commit(t, eid, tmp, source="auto", actor="worker", summary="collected", items=items)


def test_brief_has_scope_tech_surface_and_assessed(cfg, db):
    t, cat, store = _target(cfg, db)
    _add(store, t, "whatweb", "www.example.com [200 OK] Apache[2.4.49], PHP[8.1]")
    _add(store, t, "wafw00f", "No WAF detected by the generic detection")
    _add(store, t, "katana-crawl", "crawl output",
         extra_file=("katana.txt",
                     "https://www.example.com/item?id=1\nhttps://www.example.com/search?q=x&page=2\n"))
    fmod.create(db, t, "WSTG-INPV-05",
                {"title": "SQL injection in id", "status": "open",
                 "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                 "kind": "sql-injection", "subject": "id parameter"}, "admin")
    tm.set_verdict(db, t, "WSTG-INFO-02", 1, "fail", "admin")

    res = sb.build(cfg, db, cat, store, t, mode="blackbox")
    ins, surf = res["instruction"], res["surface"]

    assert "Authorization reference: ENG-123" in ins
    assert "In-scope hosts: www.example.com" in ins
    assert "Apache[2.4.49]" in ins                       # tech excerpt
    assert "No WAF detected" in ins
    assert "SQL injection in id" in ins and "(open)" in ins
    assert "WSTG-INFO-02" in ins                          # judged-fail test listed
    # surface: method + path template + parameter names, no values
    assert "GET /item?id" in surf and "GET /search?" in surf
    assert "=1" not in surf and "=x" not in surf          # values dropped
    assert res["stats"]["surface"] >= 2 and res["stats"]["findings"] == 1


def test_brief_lists_login_endpoints_and_captcha_without_secrets(cfg, db):
    t, cat, store = _target(cfg, db)
    _add(store, t, "katana-crawl", "crawl",
         extra_file=("katana.txt",
                     "https://www.example.com/login/J-Talk?userID=x&PIN=y\n"
                     "https://www.example.com/AuthorizedPointsList.aspx?lang=en\n"
                     "https://www.example.com/item?id=1\n"))
    # auth-pages stdout naming an anti-automation control (a generic word, not a secret)
    _add(store, t, "auth-pages", "login form uses google reCAPTCHA v2 on submit")

    ins = sb.build(cfg, db, cat, store, t, mode="greybox")["instruction"]
    assert "## Authentication" in ins
    assert "/login/J-Talk?PIN&userID" in ins or "/login/J-Talk?userID&PIN" in ins
    assert "recaptcha" in ins                                  # step-up indicator surfaced
    assert "embeds none by design" in ins                      # no creds/cookies carried
    assert "=x" not in ins and "=y" not in ins                 # parameter values dropped
    # "auth" in "Authorized" must NOT be taken for a login endpoint
    assert "AuthorizedPointsList" not in ins.split("## Already assessed")[0]


def test_brief_surfaces_confirm_first_leads_trimmed(cfg, db):
    t, cat, store = _target(cfg, db)
    # a probe stdout with a suspected lead whose body excerpt (after '(') must be dropped
    _add(store, t, "error-handling-tests",
         "# error probe\n"
         "    => SUSPECTED-leak: xslFile:quote [200] -> dotnet-stacktrace "
         "(at Secret.Internal.Path in d:\\build\\x.cs:line 42) [20 requests]\n"
         "clean: id:oversized [200]\n")
    _add(store, t, "xss-reflected-tests",
         "# confirm 3 REFLECTED-UNENCODED parameter(s)\nq: CONFIRMED-EXECUTED\n")
    _add(store, t, "reflection-check",
         "/login ?userID: REFLECTED-UNENCODED  script (in a '-string): raw ' <\n")

    ins = sb.build(cfg, db, cat, store, t, mode="blackbox")["instruction"]
    assert "## Confirm-first leads" in ins
    assert "### error-handling-tests" in ins
    assert "SUSPECTED-leak: xslFile:quote [200] -> dotnet-stacktrace" in ins
    assert "/login ?userID: REFLECTED-UNENCODED" in ins
    assert "q: CONFIRMED-EXECUTED" in ins
    # the response-body excerpt after '(' never leaves with the briefing
    assert "Secret.Internal.Path" not in ins and "x.cs:line 42" not in ins
    # a probe's own '#' comment/header line is not surfaced as a lead
    assert "# confirm 3 REFLECTED-UNENCODED" not in ins


def test_prefix_duplicate_leads_are_collapsed(cfg, db):
    # a probe that printed one entry whole and another cut short at the same resource:
    # the short line is a prefix of the full one and must not appear as its own lead.
    t, cat, store = _target(cfg, db)
    _add(store, t, "resource-manipulation-tests",
         "SUSPECTED-resource-manipulation: loaded attacker resource: https://www.example.com/a/Manager.aspx\n"
         "SUSPECTED-resource-manipulation: loaded attacker resource: https://www.example.com/a/Ma\n")
    leads = sb._lead_lines(store, t, cat, {"resource-manipulation-tests": {}})
    kept = [line for _, line in leads]
    assert any(line.endswith("Manager.aspx") for line in kept)
    assert not any(line.endswith("/a/Ma") for line in kept)   # prefix-only line dropped
    assert len(kept) == 1


def test_duplicate_findings_collapse_in_the_briefing(cfg, db):
    t, cat, store = _target(cfg, db)
    # a kinded finding and a kind-less duplicate (same title) left in the store from before
    # the duplicate guard; the briefing should list the issue once, with the kinded line.
    fmod.create(db, t, "WSTG-SESS-03",
                {"title": "Session not reissued on login", "status": "open",
                 "kind": "session-fixation", "subject": "asp.net_sessionid"}, "admin")
    now = dbmod.utcnow()
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO findings (target_id, test_id, title, status, created_at, created_by,"
            " updated_at, updated_by, kind, subject) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (t.id, "WSTG-SESS-01", "Session NOT reissued on login", "open", now, "x", now, "x", "", ""))

    res = sb.build(cfg, db, cat, store, t, mode="blackbox")
    ins = res["instruction"]
    assert res["stats"]["findings"] == 1
    assert ins.count("Session not reissued on login") == 1    # listed once, the kinded copy
    assert "session-fixation: asp.net_sessionid" in ins


def test_missing_authorization_is_flagged(cfg, db):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "noauth.example.com", "fqdn", parent="example.com")
    store, cat = evmod.Store(cfg, db), catmod.load()
    res = sb.build(cfg, db, cat, store, t, mode="blackbox")
    assert "no authorization reference is recorded" in res["instruction"]
    assert "fresh assessment" in res["instruction"]


def test_focus_has_fixed_checklist_and_normalized_reporting(cfg, db):
    t, cat, store = _target(cfg, db)
    ins = sb.build(cfg, db, cat, store, t, mode="blackbox")["instruction"]
    # fixed, ordered checklist so repeated runs cover the same ground
    assert "Focus and method — cover the whole checklist" in ins
    assert "Broken access control" in ins and "SSRF on every" in ins
    # don't let a quick scan mode drop items
    assert "fewer rounds per item, not" in ins
    # report misses too, and in a comparable shape
    assert "tested-no-issue /" in ins and "not-tested (say why)" in ins
    assert "class / CWE" in ins and "root cause (endpoint + CWE)" in ins
    # budget steer: trust the mapped surface, don't re-crawl
    assert "Do NOT spend budget" in ins
    # pace requests so fail2ban / lockout does not ban the IP or test account
    assert "Request pacing" in ins and "fail2ban" in ins
    assert "back off on 403 / 429 / reset / timeouts" in ins


def test_greybox_adds_credentials_section_without_cookies(cfg, db):
    t, cat, store = _target(cfg, db)
    res = sb.build(cfg, db, cat, store, t, mode="greybox")
    assert "## Credentials" in res["instruction"]
    assert "does NOT embed live session cookies" in res["instruction"]


def test_write_brief_writes_files(cfg, db):
    t, cat, store = _target(cfg, db)
    _add(store, t, "katana-crawl", "crawl",
         extra_file=("katana.txt", "https://www.example.com/a?x=1\n"))
    res = sb.write_brief(cfg, db, cat, store, t)
    names = {p.name for p in res["files"]}
    assert names == {sb.INSTRUCTION_FILE, sb.SURFACE_FILE, sb.README_FILE}
    assert res["dir"].name == "strix" and res["dir"].parent.name == "_ai"
    for p in res["files"]:
        assert p.is_file() and p.read_text()
    assert "--instruction-file" in (res["dir"] / sb.README_FILE).read_text()


def test_readme_guides_adding_a_login_by_hand(cfg, db):
    t, cat, store = _target(cfg, db)
    res = sb.write_brief(cfg, db, cat, store, t)
    readme = (res["dir"] / sb.README_FILE).read_text()
    assert "## Adding a login by hand" in readme
    assert "- Login page:" in readme and "- Username: <test user>" in readme
    assert "- Password: <test password>" in readme
    assert f"~/strix-private/{t.name}-instruction.md" in readme   # private copy, not the regenerated file
    assert "full URL" not in readme                                 # anonymize-only note
    ins = (res["dir"] / sb.INSTRUCTION_FILE).read_text()
    assert "<test password>" not in ins                            # the briefing itself stays credential-free

    res = sb.write_brief(cfg, db, cat, store, t, anonymize=True)
    readme = (res["dir"] / sb.README_FILE).read_text()
    assert "- Login page: /login" in readme and "full URL" in readme


def test_anonymize_replaces_domain_and_writes_map(cfg, db):
    t, cat, store = _target(cfg, db)
    _add(store, t, "katana-crawl", "crawl",
         extra_file=("katana.txt", "https://www.example.com/a?token=1\n"))
    res = sb.write_brief(cfg, db, cat, store, t, anonymize=True)
    ins = (res["dir"] / sb.INSTRUCTION_FILE).read_text()
    assert "www.example.com" not in ins and "example-target.test" in ins
    assert res["map_path"].is_file()


def test_scrub_removes_secret_values(cfg, db):
    t, cat, store = _target(cfg, db)
    res = sb.write_brief(cfg, db, cat, store, t, scrub=True)
    # The briefing still builds; scrubbing is a no-op on text without secrets.
    assert (res["dir"] / sb.INSTRUCTION_FILE).read_text()
