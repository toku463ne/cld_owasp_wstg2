"""wstg-cloud find: storage URLs in collected evidence, and recording the owner's buckets."""

import json
from datetime import date, timedelta

import pytest
from conftest import csrf_of

from wstg import cloud_run as cloudrun
from wstg import cloudstore as cs
from wstg import evidence as evmod
from wstg import targets as tm


@pytest.fixture
def site(db, cfg):
    t = tm.create(db, cfg, "www.example.com", "fqdn")
    today = date.today()
    tm.update_scope(db, t, allowed_hosts="www.example.com", allowed_ports="443",
                    base_url="https://www.example.com", authorization_ref="AUTH-1",
                    valid_from=str(today - timedelta(days=1)), valid_until=str(today + timedelta(days=30)),
                    actor="test")
    return tm.get(db, "www.example.com")


def _ev(root, eid, files):
    d = root / eid / "v0001"
    for name, text in files.items():
        f = d / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return d


def test_find_groups_storage_urls_from_pages_har_and_dns(tmp_path):
    page = _ev(tmp_path, "http-root-https", {"body.html":
        '<img src="https://assets-bkt.s3.amazonaws.com/img/logo.png?X-Amz-Signature=abc">'
        '<script src="https://www.example.com/app.js"></script>'})
    har = _ev(tmp_path, "har-browse", {"items/user.har": json.dumps({"log": {"entries": [
        {"request": {"url": "https://acct1.blob.core.windows.net/docs/a.pdf"}},
        {"response": {"content": {"text": "x = 'https:\\/\\/assets-bkt.s3.amazonaws.com\\/js\\/b.js'"}}}]}})})
    dns = _ev(tmp_path, "dns-fqdn", {"stdout.txt":
        "www.example.com. 300 IN CNAME files-bkt.s3-website-ap-northeast-1.amazonaws.com.\n"})
    found = cs.find([page, har, tmp_path / "missing"], [dns])
    labels = {b["label"]: b for b in found["buckets"]}
    s3 = labels["s3:assets-bkt (assets-bkt.s3.amazonaws.com)"]
    assert s3["urls"] == ["https://assets-bkt.s3.amazonaws.com/img/logo.png",
                          "https://assets-bkt.s3.amazonaws.com/js/b.js"]
    assert "http-root-https/body.html" in s3["sources"] and "har-browse/items/user.har" in s3["sources"]
    assert not any("Signature" in u for b in found["buckets"] for u in b["urls"])
    assert "azure:docs (acct1.blob.core.windows.net)" in labels
    assert any(b["name"] == "files-bkt" and "(DNS name)" in b["sources"][0] for b in found["buckets"])
    assert not any("www.example.com" in b["host"] for b in found["buckets"])


def test_find_main_writes_the_list(tmp_path, capsys):
    page = _ev(tmp_path, "site-assets", {"site/app.js": "fetch('https://storage.googleapis.com/gbkt/data.json')"})
    out = tmp_path / "out"
    assert cs.main(["find", "--from", str(page), "--dns", str(tmp_path / "none"), "--out", str(out)]) == 0
    assert "https://storage.googleapis.com/gbkt/data.json" in (out / "storage-urls.txt").read_text()
    assert json.loads((out / "storage-found.json").read_text())["buckets"][0]["name"] == "gbkt"
    assert "nothing was sent" in capsys.readouterr().out


def test_confirming_found_buckets_records_ownership(admin_client, cfg, db, site):
    store = evmod.Store(cfg, db)
    tmp = store.begin(site, "cloud-storage-urls")
    found = cs.find([_ev(tmp_path_of(cfg), "har-browse", {"a.har":
        "https://bkt1.s3.amazonaws.com/a.js https://bkt2.s3.amazonaws.com/b.js"})])
    (tmp / "storage-found.json").write_text(json.dumps(found))
    store.commit(site, "cloud-storage-urls", tmp, source="auto", actor="test", summary="found",
                 items=[evmod.Item("file", "storage-found.json", "", 0)])
    page = admin_client.get("/t/www.example.com/tools/cloud").get_data(as_text=True)
    assert "bkt1" in page and "Record as confirmed by the owner" in page
    tok = csrf_of(admin_client)
    i = [b["name"] for b in found["buckets"]].index("bkt1")
    admin_client.post("/t/www.example.com/tools/cloud/confirm", data={
        "csrf": tok, "bucket": str(i), "who": "owner, e-mail 2026-12-06",
        "extra": "https://acct9.blob.core.windows.net/c9/x.png?sig=s\nhttps://www.example.com/not-storage"})
    text = cloudrun.ownership_text(store, site)
    assert "Confirmed by the owner: owner, e-mail 2026-12-06" in text
    assert "https://bkt1.s3.amazonaws.com/a.js" in text and "bkt2" not in text
    assert "https://acct9.blob.core.windows.net/c9/x.png" in text and "sig=" not in text
    assert "www.example.com/not-storage" not in text
    assert cloudrun.confirmed_hosts(text) == ["bkt1.s3.amazonaws.com", "acct9.blob.core.windows.net"]
    # no "who": nothing recorded
    admin_client.post("/t/www.example.com/tools/cloud/confirm", data={"csrf": tok, "bucket": "0", "who": ""})
    assert store.load(site.name, "cloud-storage-ownership").version == 1


def tmp_path_of(cfg):
    p = cfg.evidence_root.parent / "fixtures"
    p.mkdir(exist_ok=True)
    return p


def test_guest_cannot_confirm(guest_client, site):
    r = guest_client.post("/t/www.example.com/tools/cloud/confirm", data={"who": "x", "extra": "https://b.s3.amazonaws.com/"})
    assert r.status_code in (400, 403)


def test_find_skips_malformed_urls(tmp_path, capsys):
    # minified script can hold 'https://[' fragments that urlsplit refuses ("Invalid IPv6 URL")
    page = _ev(tmp_path, "site-assets", {"app.js":
        'var a="https://[" + h + "]/x";var b="https://[::1/y";'
        'fetch("https://assets-bkt.s3.amazonaws.com/a.js")'})
    found = cs.find([page])
    assert [b["name"] for b in found["buckets"]] == ["assets-bkt"]
    assert cs.parse("https://[::1/y") is None
