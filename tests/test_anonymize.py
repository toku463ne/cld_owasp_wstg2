import json
import zipfile

from conftest import csrf_of

from wstg import ai_files
from wstg import anonymize as A
from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import targets as tm

import pytest


TEXT = (
    "Review of www.example.com and wwwtest.example.com at 198.51.100.23, 198.51.100.24.\n"
    "Second host 10.9.8.7. Contact abuse@example.com and noc@partner.example.org.\n"
    "Registrant: Example Co., Ltd. See example.community (a different domain).\n"
)


def test_build_apply_reverse_round_trip():
    m = A.build("example.com", TEXT, org_names=["Example Co., Ltd."], extra=["example.community"])
    anon = m.apply(TEXT)
    # Domain and all its subdomains are gone; the organization name is gone.
    assert "example.com" not in anon
    assert "Example Co" not in anon
    assert "www.example-target.test" in anon and "wwwtest.example-target.test" in anon
    # IP host octet kept, network prefix replaced (10.9.8 -> a doc prefix).
    assert "10.9.8.7" not in anon and anon.count(".7") >= 1
    # External e-mail domain replaced; the extra second domain redacted.
    assert "partner.example.org" not in anon and "example.community" not in anon
    # Exact round trip.
    assert m.reverse(anon) == TEXT


def test_domain_boundary_does_not_mangle_longer_tld():
    m = A.build("example.com", "example.community only", extra=[])
    # example.community is a different registrable domain: the .com rule must not touch it.
    assert m.apply("example.community only") == "example.community only"


def test_ip_prefixes_get_distinct_doc_ranges_and_skip_doc_and_loopback():
    m = A.build(None, "a 203.0.113.5 b 127.0.0.1 c 100.64.1.2 d 100.64.9.9", extra=[])
    kinds = {e.kind for e in m.entries}
    # 203.0.113.x is already a doc range, 127.0.0.1 is loopback: neither is mapped.
    reals = {e.real for e in m.entries if e.kind == "ip-prefix"}
    assert reals == {"100.64.1", "100.64.9"}
    out = m.apply("a 203.0.113.5 b 127.0.0.1 c 100.64.1.2 d 100.64.9.9")
    assert "203.0.113.5" in out and "127.0.0.1" in out          # untouched
    assert "100.64.1.2" not in out and "100.64.9.9" not in out   # replaced, host kept
    assert out.rstrip().endswith(".9")


def test_org_names_from_rdap_and_whois():
    rdap = json.dumps({"entities": [{"vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                               ["fn", {}, "text", "Example Org LLC"]]]}]})
    names = A.org_names_from_evidence(rdap, "Registrant Organization: Acme Inc.\nRegistrant Country: JP\n")
    assert "Example Org LLC" in names and "Acme Inc." in names
    assert "JP" not in names   # the Country line is not an org name


def test_map_file_is_saved_private(tmp_path):
    p = tmp_path / "anon-map.json"
    A.save_map(p, A.build("example.com", "x@example.com", extra=[]))
    assert (p.stat().st_mode & 0o777) == 0o600
    assert A.load_map(p).entries[0].real == "example.com"


@pytest.fixture
def env(cfg, db):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    return t, catmod.load(), evmod.Store(cfg, db)


def test_anonymized_zip_hides_identifiers_and_keeps_map_local(cfg, db, env):
    t, cat, store = env
    base = cfg.evidence_root / "www.example.com" / "_ai"
    (base).mkdir(parents=True, exist_ok=True)
    (base / "anon-extra.txt").write_text("internal-box\n# a comment\n")
    res = ai_files.anonymized_zip(cfg, db, cat, store, t, extra=["other-brand.test"], evidence="all")
    assert res["tests"], "there should be prompts to anonymize"
    assert res["map_path"].exists() and (res["map_path"].stat().st_mode & 0o777) == 0o600

    with zipfile.ZipFile(__import__("io").BytesIO(res["zip"])) as z:
        names = z.namelist()
        assert "README-for-AI.md" in names
        assert any(n.startswith("WSTG-") and n.endswith(".md") for n in names)
        assert "anon-map.json" not in names   # the map must never travel in the zip
        joined = "".join(z.read(n).decode() for n in names)
    # The target domain and its hosts, and the extra terms, are gone from the zip.
    assert "www.example.com" not in joined and "example.com" not in joined
    assert "other-brand.test" not in joined and "internal-box" not in joined
    # The host-local evidence-folder footer was dropped (no absolute paths handed out).
    assert "Evidence folders on this host" not in joined
    assert str(cfg.evidence_root) not in joined


def test_deanonymize_answers_restores_real_values(cfg, db, env):
    t, cat, store = env
    base = cfg.evidence_root / "www.example.com" / "_ai"
    ai_files.anonymized_zip(cfg, db, cat, store, t, evidence="all")  # writes the map
    ans = base / "answers"
    ans.mkdir(parents=True, exist_ok=True)
    (ans / "WSTG-INFO-02.json").write_text(
        json.dumps({"wstg_review": {"test": "WSTG-INFO-02", "target": "www.example-target.test",
                                    "overall": "-", "summary": "s", "steps": [], "findings": []}}))
    res = ai_files.deanonymize_answers(cfg, t)
    assert "WSTG-INFO-02.json" in res["restored"]
    restored = json.loads((ans / "WSTG-INFO-02.json").read_text())
    assert restored["wstg_review"]["target"] == "www.example.com"


def _commit(store, t, eid, files):
    tmp = store.begin(t, eid)
    items = []
    for name, content in files.items():
        (tmp / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp / name).write_bytes(content if isinstance(content, bytes) else content.encode())
        items.append(evmod.Item("text", name, "", 0))
    return store.commit(t, eid, tmp, source="auto", actor="test", summary="collected",
                        items=items, extra_meta={"argv": ["curl", "https://www.example.com/"], "exit_code": 0})


def test_agent_bundle_ships_raw_prompts_and_evidence(cfg, db, env):
    t, cat, store = env   # t is www.example.com (fqdn)
    _commit(store, t, "http-root-https",
            {"stdout.txt": "HTTP/1.1 200 OK\nSet-Cookie: SID=abc123secret; Secure; HttpOnly\n"
                           "Contact: admin@example.com\n",
             "body.html": "<title>Example</title>"})
    res = ai_files.agent_bundle_zip(cfg, db, cat, store, t, evidence="all")
    assert "WSTG-INFO-02" in res["tests"] and res["evidence_count"] >= 1
    with zipfile.ZipFile(__import__("io").BytesIO(res["zip"])) as z:
        names = z.namelist()
        assert "README-for-AI.md" in names
        assert any(n.startswith("prompts/WSTG-") and n.endswith(".md") for n in names)
        assert "evidence/http-root-https/stdout.txt" in names
        joined = "".join(z.read(n).decode() for n in names)
    # Real identifiers are kept (NOT anonymized); the token value is present (it is the evidence).
    assert "www.example.com" in joined and "example-target.test" not in joined
    assert "SID=abc123secret" in joined and "admin@example.com" in joined
    # The in-zip footer points at the bundled folder, and no host-absolute path leaks.
    assert "evidence/http-root-https/" in joined and str(cfg.evidence_root) not in joined


def test_bundle_prompts_list_files_and_share_the_findings(cfg, db, env):
    t, cat, store = env
    marker = "UNIQUE-BODY-MARKER-12345"
    _commit(store, t, "http-root-https", {"stdout.txt": f"HTTP/1.1 200 OK\n{marker}\n"})
    res = ai_files.agent_bundle_zip(cfg, db, cat, store, t, evidence="all")
    with zipfile.ZipFile(__import__("io").BytesIO(res["zip"])) as z:
        names = z.namelist()
        prompts = {n: z.read(n).decode() for n in names if n.startswith("prompts/")}
        readme = z.read("README-for-AI.md").decode()
        assert marker in z.read("evidence/http-root-https/stdout.txt").decode()
        assert ai_files.FINDINGS_FILE in names
    using = [p for p in prompts.values() if "evidence/http-root-https/" in p]
    # The evidence content is in the zip once, not quoted in every prompt that uses it.
    assert using and not any(marker in p for p in prompts.values())
    assert any("file(s) in evidence/http-root-https/: stdout.txt" in p for p in using)
    assert all("Findings already recorded on this target (all tests): none" in p
               or ai_files.FINDINGS_FILE in p for p in prompts.values())
    assert "Work in small batches" in readme and "about 5 at a time" in readme
    # The prompt saved on the host for a local agent still quotes the evidence.
    on_disk = (ai_files.folder(cfg, t) / "prompts" / "WSTG-INFO-02.md").read_text()
    assert marker in on_disk

    res = ai_files.agent_bundle_zip(cfg, db, cat, store, t, evidence="all", batch=0)
    with zipfile.ZipFile(__import__("io").BytesIO(res["zip"])) as z:
        readme = z.read("README-for-AI.md").decode()
    assert "Work through every test in one run" in readme and "small batches" not in readme


def test_har_slim_keeps_requests_and_text_bodies_once(tmp_path):
    import base64
    from wstg import har
    page = "<html>" + "x" * 50 + "</html>"
    entry = lambda url, mime, text, enc=None: {
        "startedDateTime": "2026-01-01T00:00:00Z", "timings": {"wait": 1}, "cache": {},
        "request": {"method": "POST", "url": url, "headers": [{"name": "Cookie", "value": "SID=abc"}],
                    "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "pin=1234"}},
        "response": {"status": 200, "headers": [{"name": "Set-Cookie", "value": "SID=abc; HttpOnly"}],
                     "content": {"mimeType": mime, "size": len(text), "text": text,
                                 **({"encoding": enc} if enc else {})}}}
    f = tmp_path / "a.har"
    f.write_text(json.dumps({"log": {"version": "1.2", "pages": [{"id": "p"}], "entries": [
        entry("https://www.example.com/a", "text/html", page),
        entry("https://www.example.com/b", "text/html", base64.b64encode(page.encode()).decode(), "base64"),
        entry("https://www.example.com/app.js", "application/javascript", "var a=1;" * 100),
        entry("https://www.example.com/i.png", "image/png", "iVBORw0KGgo=", "base64"),
        entry("https://www.example.com/long", "application/json", '{"k":"' + "y" * 500 + '"}'),
    ]}}))
    data = har.slim(f, body_cap=100)
    lines = data.decode().splitlines()
    assert len(lines) == 7 and json.loads(data)["log"]["version"] == "1.2"   # one entry per line, valid JSON
    es = json.loads(data)["log"]["entries"]
    assert all(e["request"]["postData"]["text"] == "pin=1234" and "timings" not in e for e in es)
    assert es[0]["response"]["content"]["text"] == page
    assert "same as entry 0" in es[1]["response"]["content"]["comment"]   # base64 decoded, then de-duplicated
    assert "text" not in es[2]["response"]["content"] and "not included" in es[2]["response"]["content"]["comment"]
    assert "text" not in es[3]["response"]["content"] and "iVBOR" not in data.decode()
    assert len(es[4]["response"]["content"]["text"]) == 100 and "body cut" in es[4]["response"]["content"]["comment"]
    assert es[0]["response"]["headers"][0]["value"] == "SID=abc; HttpOnly"
    (tmp_path / "bad.har").write_text("not json")
    assert har.slim(tmp_path / "bad.har") is None


def test_bundle_ships_a_slimmed_har_over_the_size_cap(cfg, db, env, tmp_path):
    t, cat, store = env
    big = {"log": {"entries": [{"request": {"method": "GET", "url": "https://www.example.com/app.js"},
                                "response": {"status": 200, "content": {
                                    "mimeType": "application/javascript", "text": "a" * 20000}}},
                               {"request": {"method": "GET", "url": "https://www.example.com/login"},
                                "response": {"status": 200, "content": {
                                    "mimeType": "text/html", "text": "<form action=/login>"}}}]}}
    _commit(store, t, "har-browse", {"items/001-user.har": json.dumps(big)})
    out = tmp_path / "b.zip"
    stats = ai_files.write_bundle(cfg, db, cat, store, t, out, evidence="all", max_file=5000)
    with zipfile.ZipFile(out) as z:
        har_text = z.read("evidence/har-browse/items/001-user.har").decode()
    assert "<form action=/login>" in har_text and "aaaa" not in har_text
    assert not any(".har" in s for s in stats["skipped"])


def test_ipv6_and_brand_label_are_replaced_and_restored():
    text = ("AAAA 2606:4700:10::6816:1a2b and again 2606:4700:10::6816:1a2b; doc 2001:db8::5; "
            "time 12:34:56; css a::before; loopback ::1\n<title>Example Shop</title> bucket example-assets\n")
    m = A.build("example.com", A.scan(text), brand=True)
    out = m.apply(text)
    assert "2606:4700" not in out and "2001:db8::1" in out
    assert "2001:db8::5" in out and "12:34:56" in out and "a::before" in out and "::1" in out
    assert "Example Shop" not in out and "exampleorg Shop" in out and "exampleorg-assets" in out
    assert "2606:4700:10::6816:1a2b" in m.reverse(out)
    # Without brand=True the bare label is left alone (the prompt-only zip keeps its behaviour).
    assert "Example Shop" in A.build("example.com", text).apply(text)


def test_anonymized_bundle_rewrites_evidence_files_and_names(cfg, db, env, tmp_path):
    t, cat, store = env   # t is www.example.com (fqdn)
    _commit(store, t, "http-root-https",
            {"stdout.txt": "HTTP/1.1 200 OK\nServer at 8.8.4.4 and 2606:4700::1111\n"
                           "Contact: admin@partner.example.org\n",
             "www.example.com.html": "<title>Example Portal</title><a href=//cdn.example.com/x>",
             "shot.png": b"\x89PNG\r\n\x1a\n\0\0 www.example.com"})
    out = tmp_path / "anon.zip"
    stats = ai_files.write_bundle(cfg, db, cat, store, t, out, evidence="all", anonymize=True,
                                  extra=["Portal"])
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        joined = "".join(z.read(n).decode() for n in names) + "".join(names)
    assert "evidence/http-root-https/www.example-target.test.html" in names
    assert not any(n.endswith(".png") for n in names)
    assert any("shot.png" in s and "not text" in s for s in stats["skipped"])
    for real in ("example.com", "8.8.4.4", "2606:4700", "partner.example.org", "Example Portal",
                 str(cfg.evidence_root)):
        assert real not in joined
    assert "example-target.test" in joined and "anonymized" in joined
    # The map stays on the host and restores the real values.
    assert stats["map_path"].exists() and "anon-map" not in "".join(names)
    m = A.load_map(stats["map_path"])
    assert "www.example.com" in m.reverse("www.example-target.test")


def test_agent_bundle_scrub_redacts_secrets_only(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https",
            {"stdout.txt": "HTTP/1.1 200 OK\nSet-Cookie: SID=abc123secret; Secure; HttpOnly\n"
                           "Contact: admin@example.com\n"})
    res = ai_files.agent_bundle_zip(cfg, db, cat, store, t, evidence="all", scrub=True)
    with zipfile.ZipFile(__import__("io").BytesIO(res["zip"])) as z:
        body = z.read("evidence/http-root-https/stdout.txt").decode()
        joined = "".join(z.read(n).decode() for n in z.namelist())
    # Cookie value and e-mail local part gone; the cookie name, flags and domain stay.
    assert "abc123secret" not in body and "SID=[REDACTED]" in body and "Secure" in body
    assert "admin@example.com" not in body and "[redacted]@example.com" in body
    # Identity is still not anonymized.
    assert "www.example.com" in joined


def test_write_bundle_is_atomic_file(cfg, db, env, tmp_path):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})
    out = tmp_path / "b.zip"
    res = ai_files.write_bundle(cfg, db, cat, store, t, out, evidence="all")
    assert out.is_file() and not out.with_name(".b.zip.tmp").exists()
    assert res["tests"] and "WSTG-INFO-02" in res["tests"]
    with zipfile.ZipFile(out) as z:
        assert "README-for-AI.md" in z.namelist()


def test_bundle_run_background_build_and_status(cfg, db, env):
    from wstg import bundle_run
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})
    assert bundle_run.status(cfg, t) is None   # never built

    class FakeProc:
        pid = 999999   # not a live pid

    def fake_popen(argv, **kw):   # build synchronously, like wstg ai-bundle does
        ai_files.write_bundle(cfg, db, cat, store, t, bundle_run.zip_path(cfg, t), evidence="all")
        return FakeProc()

    bundle_run.start(cfg, t, evidence="all", scrub=False, actor="tester", popen=fake_popen)
    st = bundle_run.status(cfg, t)
    assert st["ready"] and not st["running"] and not st["failed"] and st["size"] > 0


def test_web_bundle_build_and_download(admin_client, cfg, db, monkeypatch):
    from wstg import bundle_run, catalog as catmod, evidence as evmod

    def post(url, **d):
        d["csrf"] = csrf_of(admin_client)
        return admin_client.post(url, data=d)

    post("/targets/new", name="example.com", type="domain")
    post("/targets/new", name="www.example.com", type="fqdn", parent="example.com")
    t = tm.get(db, "www.example.com")
    store = evmod.Store(cfg, db)
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})

    def fake_popen(argv, **kw):   # the web start() builds in the background; do it in-process
        class FakeProc:
            pid = 999999
        ai_files.write_bundle(cfg, db, catmod.load(), store, t, bundle_run.zip_path(cfg, t), evidence="all")
        return FakeProc()
    monkeypatch.setattr(bundle_run, "_POPEN", fake_popen)

    assert post("/t/www.example.com/ai/bundle-build", evidence="all").status_code == 302
    r = admin_client.get("/t/www.example.com/ai/bundle-download")
    assert r.status_code == 200 and r.mimetype == "application/zip"
    with zipfile.ZipFile(__import__("io").BytesIO(r.get_data())) as z:
        assert "README-for-AI.md" in z.namelist()
        assert any(n.startswith("prompts/WSTG-") for n in z.namelist())
        assert b"no training, no memory" not in z.read("README-for-AI.md")   # cleared AI: not needed


def test_web_anonymized_bundle_build_and_download(admin_client, cfg, db, monkeypatch):
    from wstg import bundle_run, catalog as catmod, evidence as evmod

    def post(url, **d):
        d["csrf"] = csrf_of(admin_client)
        return admin_client.post(url, data=d)

    post("/targets/new", name="example.com", type="domain")
    post("/targets/new", name="www.example.com", type="fqdn", parent="example.com")
    t = tm.get(db, "www.example.com")
    store = evmod.Store(cfg, db)
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\nServer: secret-host\n"})
    seen = {}

    def fake_popen(argv, **kw):   # run what the detached `wstg ai-bundle --anonymize` would
        class FakeProc:
            pid = 999999
        seen["argv"] = argv
        ai_files.write_bundle(cfg, db, catmod.load(), store, t, bundle_run.zip_path(cfg, t),
                              evidence="all", anonymize="--anonymize" in argv)
        return FakeProc()
    monkeypatch.setattr(bundle_run, "_POPEN", fake_popen)

    r = post("/t/www.example.com/ai/bundle-build", evidence="all", anonymize="1",
             extra="secret-host\n\n other-brand.test \n")
    assert r.status_code == 302 and "--anonymize" in seen["argv"]
    extra = cfg.evidence_root / "www.example.com" / "_ai" / "anon-extra.txt"
    assert extra.read_text() == "secret-host\nother-brand.test\n"   # terms go by file, not argv
    assert "secret-host" not in " ".join(seen["argv"])
    assert bundle_run.status(cfg, t)["anonymize"] is True

    page = admin_client.get("/t/www.example.com/").get_data(as_text=True)
    assert "Download anonymized evidence bundle" in page and "other-brand.test" in page
    r = admin_client.get("/t/www.example.com/ai/bundle-download")
    assert r.status_code == 200 and "ai-anon-bundle.zip" in r.headers["Content-Disposition"]
    with zipfile.ZipFile(__import__("io").BytesIO(r.get_data())) as z:
        blob = b"".join(z.read(n) for n in z.namelist()) + " ".join(z.namelist()).encode()
    assert b"www.example.com" not in blob and b"secret-host" not in blob
    assert b"no training, no memory" in blob   # the anonymized hand-over states the conditions

    # a plain build afterwards leaves the saved terms alone and is not marked anonymized
    assert seen["argv"][seen["argv"].index("--batch") + 1] == "5"   # default: batches
    assert post("/t/www.example.com/ai/bundle-build", evidence="all", extra="", batch="0").status_code == 302
    assert seen["argv"][seen["argv"].index("--batch") + 1] == "0" and bundle_run.status(cfg, t)["batch"] == 0
    assert 'name="batch" value="0" checked' in admin_client.get("/t/www.example.com/").get_data(as_text=True)
    assert "--anonymize" not in seen["argv"] and extra.read_text() == "secret-host\nother-brand.test\n"
    assert not bundle_run.status(cfg, t)["anonymize"]


def test_web_anonymized_zip_and_deanonymize(admin_client, cfg, db):
    def post(url, **d):
        d["csrf"] = csrf_of(admin_client)
        return admin_client.post(url, data=d)

    post("/targets/new", name="example.com", type="domain")
    post("/targets/new", name="www.example.com", type="fqdn", parent="example.com")

    r = post("/t/www.example.com/ai/anonymized-zip", evidence="all", extra="secret-host")
    assert r.status_code == 200 and r.mimetype == "application/zip"
    assert b"www.example.com" not in r.get_data() and b"secret-host" not in r.get_data()

    ans = cfg.evidence_root / "www.example.com" / "_ai" / "answers"
    ans.mkdir(parents=True, exist_ok=True)
    (ans / "WSTG-INFO-02.json").write_text(json.dumps(
        {"wstg_review": {"test": "WSTG-INFO-02", "target": "www.example-target.test",
                         "overall": "-", "summary": "s", "steps": [], "findings": []}}))
    r = post("/t/www.example.com/ai/deanonymize")
    assert r.status_code == 302
    assert "www.example.com" in (ans / "WSTG-INFO-02.json").read_text()


def test_hyphenated_ip_versions_certificates_and_base64_values():
    import base64
    origin = base64.urlsafe_b64encode(b"https://www.example.com:443").decode().rstrip("=")
    text = ("Nmap scan report for ec2-8-8-4-4.ap.compute.amazonaws.test (8.8.4.4)\n"
            "User-Agent: Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36\n"
            "<script src=/js/jquery.scrollTo-1.4.3.1-min.js></script> AjaxPro version 9.2.17.1\n"
            "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUd3d3LmV4YW1wbGUuY29t\n-----END CERTIFICATE-----\n"
            f"https://captcha.test/anchor?co={origin}.&hl=en\n"
            "not base64 text: GenericFiles/Responsive/assets/js/base/main\n")
    m = A.build("example.com", A.scan(text))
    out = m.apply_deep(text)
    # The address is replaced in both spellings; the host octet is kept.
    assert "8.8.4.4" not in out and "8-8-4-4" not in out and "ec2-192-0-2-4." in out and "(192.0.2.4)" in out
    # Versions are not addresses.
    assert "Chrome/131.0.0.0" in out and "scrollTo-1.4.3.1-min.js" in out and "version 9.2.17.1" in out
    # The certificate body is gone, its frame stays.
    assert "MIIBsz" not in out and "-----BEGIN CERTIFICATE----- [removed by anonymization]" in out
    # A base64 value that holds the host is rewritten, still base64 and still unpadded.
    new = out.split("co=")[1].split(".&")[0]
    assert new != origin and base64.urlsafe_b64decode(new + "=" * (-len(new) % 4)) == b"https://www.example-target.test:443"
    assert "GenericFiles/Responsive/assets/js/base/main" in out
    assert "ec2-8-8-4-4" in m.reverse(out)
