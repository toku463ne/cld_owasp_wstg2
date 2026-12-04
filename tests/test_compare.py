"""Comparison of one target under two tags."""

import json

import pytest

from wstg import ai_review as ar
from wstg import catalog as catmod
from wstg import compare as cmp
from wstg import evidence as evmod
from wstg import findings as fm
from wstg import tags as tagmod
from wstg import targets as tm

BLOCK = "<title>Attention Required! | Cloudflare</title>"
VEC = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VEC_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"


def review(overall, steps, findings=()):
    body = {"test": "WSTG-INPV-05", "target": "www.example.com", "overall": overall, "summary": "s",
            "steps": [{"step": n, "verdict": v, "reason": "r"} for n, v in steps], "findings": list(findings)}
    return json.dumps({"wstg_review": body})


@pytest.fixture
def world(cfg, db):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    evs = {e.id: e for e in [
        catmod.Evidence(id="crawl", title="Crawl", target_type="fqdn", kind="auto", level="full", passive=False,
                        argv=("true",)),
        catmod.Evidence(id="dns", title="DNS", target_type="fqdn", kind="auto", level="light", passive=True,
                        argv=("true",)),
        catmod.Evidence(id="sqli", title="SQLi probe", target_type="fqdn", kind="auto", level="active",
                        passive=False, argv=("true",)),
        catmod.Evidence(id="note", title="Note", target_type="fqdn", kind="manual", description="d"),
        catmod.Evidence(id="never", title="Never", target_type="fqdn", kind="auto", level="light", passive=True,
                        argv=("true",)),
        catmod.Evidence(id="whois", title="Whois", target_type="domain", kind="auto", level="light", passive=True,
                        argv=("true",)),
    ]}
    tests = {"WSTG-INPV-05": catmod.Test(id="WSTG-INPV-05", category="INPV", category_name="Input", title="SQL injection",
                                         summary="s", target_types=("fqdn",), owasp_path="x"),
             "WSTG-INFO-01": catmod.Test(id="WSTG-INFO-01", category="INFO", category_name="Info", title="Recon",
                                         summary="s", target_types=("fqdn",), owasp_path="x")}
    scs = {"WSTG-INPV-05": catmod.Scenario(id="WSTG-INPV-05", overview="o", pass_criteria="p", fail_criteria="f", steps=(
               catmod.Step(summary="probe", evidence=("sqli",)), catmod.Step(summary="read", evidence=("crawl",)))),
           "WSTG-INFO-01": catmod.Scenario(id="WSTG-INFO-01", overview="o", pass_criteria="p", fail_criteria="f", steps=(
               catmod.Step(summary="dns", evidence=("dns",)),))}
    cat = catmod.Catalog(wstg_version="4.2", tests=tests, evidence=evs, scenarios=scs)
    store = evmod.Store(cfg, db)
    tagmod.create(db, t, "cf-off", "admin", "no CDN")
    tagmod.create(db, t, "cf-on", "admin", "behind the CDN")

    def add(eid, text):
        tmp = store.begin(t, eid)
        (tmp / "stdout.txt").write_text(text)
        return store.commit(t, eid, tmp, source="auto", actor="worker", summary="collected",
                            items=[evmod.Item("text", "stdout.txt", "", 0)])

    store.select_tag(t, "cf-off", "admin")
    add("crawl", "\n".join(f"https://www.example.com/p{i}" for i in range(10)))
    add("dns", "www.example.com. A 8.8.8.8\nmail A 1.1.1.1\ninternal 10.0.0.5 192.0.2.7\n")
    add("sqli", "id: SUSPECTED-error\nq: SUSPECTED-error\nname: clean\n")
    store.add_text(t, "note", "only before", "n", "admin")
    text = review("fail", [(1, "fail"), (2, "pass")],
                  [{"title": "SQL injection in id", "summary": "s", "impact": "i", "reproduction": "r",
                    "cvss_vector": VEC, "cvss_rationale": "c"}])
    rv = ar.parse(text, test_id="WSTG-INPV-05", target_name=t.name, step_count=2)
    ar.apply(db, store, cat, t, rv, text, "admin", create_findings=True)

    store.select_tag(t, "cf-on", "admin")
    add("crawl", "https://www.example.com/p0\nhttps://www.example.com/p1\n")
    add("dns", "www.example.com. A 9.9.9.9\nmail A 1.1.1.1\nold record 8.8.8.8\n")
    add("sqli", "id: 403\nq: 403\n" + BLOCK + "\n")
    text = review("pass", [(1, "pass"), (2, "pass")],
                  [{"title": "SQL injection in id", "summary": "s", "impact": "i", "reproduction": "r",
                    "cvss_vector": VEC_LOW, "cvss_rationale": "c"}])
    rv = ar.parse(text, test_id="WSTG-INPV-05", target_name=t.name, step_count=2)
    ar.apply(db, store, cat, t, rv, text, "admin")
    return t, cat, store


def test_build(cfg, db, world):
    t, cat, store = world
    d = cmp.build(cfg, db, cat, store, t, "cf-off", "cf-on")
    assert tagmod.selected_name(db, t) == "cf-on"                       # the selection is not touched
    json.dumps(d)                                                       # exportable as it is
    rows = {r["id"]: r for g in d["groups"] for r in g["rows"]}
    assert set(rows) == {"crawl", "dns", "sqli", "note"}                 # never: not collected under either; whois: domain
    assert [g["skipped"] for g in d["groups"]] == [1, 0, 0]

    assert rows["crawl"]["a"]["lines"] == 10 and rows["crawl"]["b"]["lines"] == 2
    assert rows["crawl"]["change"] == "less" and "(-80%)" in rows["crawl"]["change_text"]
    assert rows["sqli"]["a"]["flags"] == {"SUSPECTED-error": 2} and rows["sqli"]["b"]["blocked"] is True
    assert rows["sqli"]["change"] == "blocked" and "under cf-on" in rows["sqli"]["change_text"]
    # collected under one tag only: shown as not collected, never filled from the other tag
    assert rows["note"]["b"]["state"] == "not collected" and rows["note"]["change"] == "incomparable"

    # the old address is still in the evidence of the second tag; private / documentation ranges are left out
    assert [i["ip"] for i in d["origin"]["both"]] == ["1.1.1.1", "8.8.8.8"]
    assert d["origin"]["both"][1] == {"ip": "8.8.8.8", "a": ["dns"], "b": ["dns"]}
    assert [i["ip"] for i in d["origin"]["only_b"]] == ["9.9.9.9"] and d["origin"]["only_a"] == []

    tests = {r["id"]: r for r in d["tests"]}
    r = tests["WSTG-INPV-05"]
    # the AI's pass under cf-on was refused for step 1 (blocked evidence): the test is not a pass there
    assert (r["a"], r["b"], r["ai_a"], r["ai_b"]) == ("fail", "started", "fail", "pass")
    assert r["change"] == "blocked" and r["blocked_b"] == ["sqli"]
    assert r["steps"] == [{"step": 1, "summary": "probe", "a": "fail", "b": "-"}]
    assert tests["WSTG-INFO-01"]["change"] == "same" and tests["WSTG-INFO-01"]["a"] == "started"

    rec = d["findings"]["recorded"]
    assert [f["title"] for f in rec["only_a"]] == ["SQL injection in id"] and rec["both"] == rec["only_b"] == []
    p = d["findings"]["proposals"][0]
    assert p["change"] == "cvss changed" and p["cvss_a"]["score"] == 9.8 and p["cvss_b"]["score"] < 4
    s = d["summary"]
    assert s["tests"]["blocked"] == 1 and s["evidence"]["blocked"] == 1 and s["blocked_b"] == 1 and s["blocked_a"] == 0
    assert s["findings_a"] == 1 and s["findings_b"] == 0 and s["top_cvss_a"] == 9.8 and s["origin_both"] == 2
    w = " ".join(d["warnings"])
    assert "collected on one side only (note)" in w and "AI model" in w and "not recorded" in w

    md = cmp.to_markdown(d)
    for needle in ("# www.example.com: cf-off compared with cf-on", "| sqli |", "BLOCKED", "| 8.8.8.8 | dns | dns |",
                   "WSTG-INPV-05 step 1 (probe): fail -> -", "### Only under cf-off", "cvss changed"):
        assert needle in md


def test_still_fails_and_finding_under_both(cfg, db, world):
    t, cat, store = world
    tm.set_verdict(db, t, "WSTG-INPV-05", 2, "fail", "admin")           # under cf-on: fails through the CDN
    fid = fm.list_for(db, t)[0]["id"]
    fm.tag_selected(db, t, fid, "admin")
    d = cmp.build(cfg, db, cat, store, t, "cf-off", "cf-on")
    r = {x["id"]: x for x in d["tests"]}["WSTG-INPV-05"]
    assert r["change"] == "still" and "application needs the fix" in r["change_text"]
    assert len(d["findings"]["recorded"]["both"]) == 1 and d["summary"]["findings_b"] == 1


def test_warnings_for_runs_and_models(cfg, db, world):
    t, cat, store = world
    for tag, mode in (("cf-off", "full"), ("cf-off", "active"), ("cf-on", "light")):
        db.connect().execute("INSERT INTO jobs (target_id, mode, status, created_at, created_by, tag)"
                             " VALUES (?,?,?,?,?,?)", (t.id, mode, "done", "2026-01-01T00:00:00Z", "admin", tag))
    for tag, model in (("cf-off", "model-a"), ("cf-on", "model-b")):
        answers = store._ai_folder(t, tag) / "answers"
        answers.mkdir(parents=True, exist_ok=True)
        cmp.record_model(answers, "WSTG-INPV-05", model)
    w = " ".join(cmp.build(cfg, db, cat, store, t, "cf-off", "cf-on")["warnings"])
    assert "Recon (full) was run to the end under cf-off but not under cf-on" in w
    assert "Active probes was run to the end under cf-off but not under cf-on" in w
    assert "different models: model-a under cf-off, model-b under cf-on" in w


def test_errors(cfg, db, world):
    t, cat, store = world
    with pytest.raises(cmp.CompareError, match="two different"):
        cmp.build(cfg, db, cat, store, t, "cf-on", "cf-on")
    with pytest.raises(cmp.CompareError, match="no tag"):
        cmp.build(cfg, db, cat, store, t, "cf-on", "nope")


def test_web_compare(admin_client, guest_client, db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    store = evmod.Store(cfg, db)
    assert "Add tags" in admin_client.get("/t/www.example.com/compare").get_data(as_text=True)
    tagmod.create(db, t, "cf-off", "admin")
    tagmod.create(db, t, "cf-on", "admin")
    store.select_tag(t, "cf-off", "admin")
    store.add_text(t, "har-browse", "one\ntwo\n", "n", "admin")
    store.select_tag(t, "cf-on", "admin")
    store.add_text(t, "har-browse", BLOCK, "n", "admin")
    page = guest_client.get("/t/www.example.com/compare").get_data(as_text=True)      # defaults: cf-off -> cf-on
    assert 'id="compare-summary"' in page and "har-browse" in page and "blocked by a WAF/CDN under cf-on" in page
    r = admin_client.get("/t/www.example.com/compare?a=cf-off&b=cf-on&format=md")
    assert r.headers["Content-Disposition"].endswith('compare-www.example.com-cf-off-www.example.com-cf-on.md')
    assert r.get_data(as_text=True).startswith("# www.example.com: cf-off compared with cf-on")
    data = json.loads(admin_client.get("/t/www.example.com/compare?a=cf-on&b=cf-off&format=json").get_data(as_text=True))
    assert data["a"] == "cf-on" and data["b"] == "cf-off"
    assert data["summary"]["tests"]["blocked"] == 0      # a challenge in a browser capture does not block the tests
    assert "two different" in admin_client.get("/t/www.example.com/compare?a=cf-on&b=cf-on").get_data(as_text=True)


def test_cross_fqdn_reuses_an_untagged_target(cfg, db):
    """Two FQDNs to the same web server: one has evidence already (no tag, cf-off), the
    other is behind the CDN. Compare them without tagging the first."""
    a = tm.create(db, cfg, "nocdn.example.com", "fqdn")
    b = tm.create(db, cfg, "cdn.example.com", "fqdn")
    store = evmod.Store(cfg, db)

    def add(t, eid, text):
        tmp = store.begin(t, eid); (tmp / "stdout.txt").write_text(text)
        return store.commit(t, eid, tmp, source="auto", actor="w", summary="s",
                            items=[evmod.Item("text", "stdout.txt", "", 0)])

    add(a, "crawl", "\n".join(f"u{i} 203.0.113.50 8.8.8.8" for i in range(8)))   # origin IP leaks (8.8.8.8 public)
    add(b, "crawl", "u0 203.0.113.50 8.8.8.8\n" + BLOCK)                   # still leaks (8.8.8.8), and blocked
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={
        "crawl": catmod.Evidence(id="crawl", title="Crawl", target_type="fqdn", kind="auto", level="full",
                                 passive=False, argv=("true",))}, scenarios={})
    # no tags on either target: both sides are "no tag"
    d = cmp.build(cfg, db, cat, store, a, "", "", b_target=b)
    assert d["cross"] and d["target_a"] == "nocdn.example.com" and d["target_b"] == "cdn.example.com"
    assert d["a"] == "nocdn.example.com/no tag" and d["b"] == "cdn.example.com/no tag"
    rows = {r["id"]: r for g in d["groups"] for r in g["rows"]}
    assert rows["crawl"]["a"]["lines"] == 8 and rows["crawl"]["change"] == "blocked"
    assert rows["crawl"]["a"]["target"] == "nocdn.example.com" and rows["crawl"]["b"]["target"] == "cdn.example.com"
    # the origin IP is visible through both host names
    assert [i["ip"] for i in d["origin"]["both"]] == ["8.8.8.8"]
    assert any("different targets" in w for w in d["warnings"])
    md = cmp.to_markdown(d)
    assert "nocdn.example.com/no tag compared with cdn.example.com/no tag" in md and "8.8.8.8" in md


def test_cross_fqdn_findings_matched_by_key(cfg, db):
    from wstg import findings as fm
    a = tm.create(db, cfg, "nocdn.example.com", "fqdn")
    b = tm.create(db, cfg, "cdn.example.com", "fqdn")
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={}, scenarios={})
    k = {"kind": "sql-injection", "subject": "/search?q"}
    fm.create(db, a, "WSTG-INPV-05", dict(k, title="SQLi in q", status="open", cvss_vector=VEC), "admin")
    fm.create(db, b, "WSTG-INPV-05", dict(k, title="SQLi in q", status="open", cvss_vector=VEC), "admin")
    fm.create(db, a, "WSTG-INFO-02", {"title": "Server banner", "status": "open"}, "admin")
    d = cmp.build(cfg, db, cat, store=evmod.Store(cfg, db), a_target=a, a="", b="", b_target=b)
    rec = d["findings"]["recorded"]
    assert [f["title"] for f in rec["both"]] == ["SQLi in q"]          # matched across the two FQDNs by kind+subject
    assert [f["title"] for f in rec["only_a"]] == ["Server banner"]
    assert rec["only_b"] == []


def test_cross_target_must_be_same_type(cfg, db):
    dom = tm.create(db, cfg, "example.com", "domain")
    fqdn = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence={}, scenarios={})
    with pytest.raises(cmp.CompareError, match="same type"):
        cmp.build(cfg, db, cat, store=evmod.Store(cfg, db), a_target=dom, a="", b="", b_target=fqdn)


def test_web_cross_fqdn(admin_client, db, cfg):
    a = tm.create(db, cfg, "nocdn.example.com", "fqdn")
    b = tm.create(db, cfg, "cdn.example.com", "fqdn")
    store = evmod.Store(cfg, db)
    store.add_text(a, "har-browse", "a\nb\nc\n", "n", "admin")
    store.add_text(b, "har-browse", BLOCK, "n", "admin")
    page = admin_client.get("/t/nocdn.example.com/compare").get_data(as_text=True)
    assert "cdn.example.com" in page                                  # offered as the other side
    r = admin_client.get("/t/nocdn.example.com/compare?a=&b=&b_target=cdn.example.com")
    body = r.get_data(as_text=True)
    assert "two host names" in body.lower() or "different targets" in body
    assert "blocked by a WAF/CDN under cdn.example.com/no tag" in body
    md = admin_client.get("/t/nocdn.example.com/compare?a=&b=&b_target=cdn.example.com&format=md")
    assert md.headers["Content-Disposition"].endswith("compare-nocdn.example.com-notag-cdn.example.com-notag.md")
