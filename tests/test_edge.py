"""WAF/CDN block detection: signatures, the senders' count, the stored record."""

import pytest

from wstg import ai_review as ar
from wstg import catalog as catmod
from wstg import edge
from wstg import evidence as evmod
from wstg import targets as tm

CHALLENGE = "<html><head><title>Just a moment...</title></head><body>checking your browser</body></html>"
BLOCK = "<title>Attention Required! | Cloudflare</title><h1>Sorry, you have been blocked</h1>"


@pytest.fixture(autouse=True)
def clean():
    edge.reset()
    yield
    edge.reset()


def test_only_block_answers_count():
    # a normal answer of a site behind a CDN is not a block
    normal = [("Server", "cloudflare"), ("CF-RAY", "8a1b2c3d4e5f-NRT")]
    assert edge.response_block(200, normal, "<script src=/cdn-cgi/challenge-platform/scripts/jsd/main.js>") == ""
    assert edge.response_block(403, normal, "Forbidden") == ""
    assert edge.response_block(200, normal, CHALLENGE) == ""           # quoted in a 200 page: not a block answer
    assert edge.response_block(None, [], "") == ""
    assert edge.response_block(403, normal + [("cf-mitigated", "challenge")], b"") == "cloudflare-challenge"
    assert edge.response_block(403, {"Server": "cloudflare"}, BLOCK.encode()) == "cloudflare-block"
    assert edge.response_block(403, [], "error code: 1020") == "cloudflare-block"
    assert edge.response_block(403, [("x-amzn-waf-action", "block")], "") == "aws-waf"
    assert edge.response_block(403, [], "Request unsuccessful. Incapsula incident ID: 1-2-3") == "imperva"
    assert edge.response_block(200, [], "The requested URL was rejected. Please consult with your administrator.") == "f5"
    assert edge.response_block(403, [], "The requested URL was rejected. Please consult with your administrator.") == "f5"


def test_count_and_summary_line():
    assert edge.summary_line() == ""
    edge.count(200, [], "ok")
    edge.count(403, [("cf-mitigated", "challenge")], "")
    edge.count(403, [], BLOCK)
    line = edge.summary_line()
    assert line == ("EDGE-BLOCK: 2 of 3 responses blocked by a WAF/CDN (cloudflare-block 1, cloudflare-challenge 1)")


def test_scan_files(tmp_path):
    (tmp_path / "items").mkdir()
    (tmp_path / "stdout.txt").write_text("GET / 200\nGET /admin 404\nserver: cloudflare\ncf-ray: 1\n")
    assert edge.scan_files(tmp_path) == {}
    (tmp_path / "items" / "headers.txt").write_text("HTTP/2 403\r\ncf-mitigated: challenge\r\n\r\n" + CHALLENGE)
    (tmp_path / "items" / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n\0\0Sorry, you have been blocked")
    (tmp_path / "meta.json").write_text("Sorry, you have been blocked")
    found = edge.scan_files(tmp_path)
    assert found == {"signals": {"cloudflare-challenge": 2}, "files": ["items/headers.txt"]}
    assert "block or challenge pages" in edge.note(found)
    # a tool's own summary is taken as counted, not counted again from the text
    (tmp_path / "stdout.txt").write_text(
        "p1 -> 403\nEDGE-BLOCK: 37 of 120 responses blocked by a WAF/CDN (cloudflare-block 7, cloudflare-challenge 30)\n")
    (tmp_path / "items" / "headers.txt").unlink()
    found = edge.scan_files(tmp_path)
    assert found["blocked"] == 37 and found["total"] == 120
    assert found["signals"] == {"cloudflare-block": 7, "cloudflare-challenge": 30}
    assert edge.note(found).startswith("37 of 120 requests were blocked by a WAF/CDN")
    # a HAR keeps the header as JSON
    (tmp_path / "stdout.txt").write_text('{"name": "cf-mitigated", "value": "challenge"}')
    assert edge.scan_files(tmp_path)["signals"] == {"cloudflare-challenge": 1}


@pytest.fixture
def setup(cfg, db):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    evs = {e.id: e for e in [
        catmod.Evidence(id="probe-a", title="a", target_type="fqdn", kind="manual", description="d"),
        catmod.Evidence(id="har-browse", title="b", target_type="fqdn", kind="manual", description="d"),
    ]}
    sc = catmod.Scenario(id="WSTG-INFO-02", overview="o", pass_criteria="p", fail_criteria="f", steps=(
        catmod.Step(summary="one", evidence=("probe-a",)),
        catmod.Step(summary="two", evidence=("har-browse",)),
    ))
    cat = catmod.Catalog(wstg_version="4.2", tests={}, evidence=evs, scenarios={sc.id: sc})
    return t, cat, evmod.Store(cfg, db)


def test_blocked_is_recorded_with_the_version_and_is_never_a_pass(db, setup):
    import json
    t, cat, store = setup
    v = store.add_text(t, "probe-a", "id=1' -> 403\n" + BLOCK, "probe", "admin")
    assert v.meta["edge"]["signals"] == {"cloudflare-block": 2}
    row = store.latest_rows(t)["probe-a"]
    assert row["status"] == "complete" and row["blocked"] == 1 and "cloudflare-block" in row["blocked_note"]
    store.add_text(t, "har-browse", CHALLENGE, "capture", "admin")       # a capture: flagged, but usable

    body = {"test": "WSTG-INFO-02", "target": t.name, "overall": "pass", "summary": "s",
            "steps": [{"step": 1, "verdict": "pass", "reason": "r"}, {"step": 2, "verdict": "pass", "reason": "r"}]}
    text = json.dumps({"wstg_review": body})
    rv = ar.parse(text, test_id="WSTG-INFO-02", target_name=t.name, step_count=2)
    out = {r["step"]: r for r in ar.apply(db, store, cat, t, rv, text, "admin")["results"]}
    assert out[1]["outcome"] == "refused" and "blocked by a WAF/CDN in probe-a" in out[1]["note"]
    assert out[2]["outcome"] == "applied"
    assert tm.verdicts(db, t)["WSTG-INFO-02"] == {2: "pass"}
    # a fail through the WAF is still a fail
    body["steps"] = [{"step": 1, "verdict": "fail", "reason": "payload reflected"}]
    text = json.dumps({"wstg_review": body})
    rv = ar.parse(text, test_id="WSTG-INFO-02", target_name=t.name, step_count=2)
    assert ar.apply(db, store, cat, t, rv, text, "admin")["results"][0]["outcome"] == "applied"

    # a later clean version is not blocked
    v2 = store.edit_item(t, "probe-a", 0, text="id=1' -> 200 no error", actor="admin")
    assert "edge" not in v2.meta and store.latest_rows(t)["probe-a"]["blocked"] == 0


def test_senders_count_blocked_answers(monkeypatch):
    from wstg import entrypoints as ep

    class Resp:
        status, code = 403, 403
        headers = {"cf-mitigated": "challenge", "Content-Type": "text/html"}

        def read(self, n):
            return b"x"

        def close(self):
            pass

    class Opener:
        def open(self, req, timeout=None):
            return Resp()

    monkeypatch.setattr(ep.urllib.request, "build_opener", lambda *a: Opener())
    assert ep.fetch("https://www.example.com/").status == 403
    assert edge.summary_line().startswith("EDGE-BLOCK: 1 of 1 responses blocked")


def test_pages_show_blocked(admin_client, db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    evmod.Store(cfg, db).add_text(t, "har-browse", BLOCK, "capture", "admin")
    page = admin_client.get("/t/www.example.com/evidence/har-browse").get_data(as_text=True)
    assert 'id="blocked"' in page and "never a pass" in page
    for path in ("/t/www.example.com/manual", "/t/www.example.com/auto", "/t/www.example.com/"):
        assert admin_client.get(path).status_code == 200
    assert ">blocked</span>" in admin_client.get("/t/www.example.com/manual").get_data(as_text=True)
