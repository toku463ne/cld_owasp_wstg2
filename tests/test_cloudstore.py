"""Cloud storage anonymous-access probe (WSTG-CONF-11 step 4); no network: fetch is faked."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from wstg import cloudstore as cs
from wstg.entrypoints import Answer


def test_parse_providers():
    b = cs.parse("https://example-assets.s3.amazonaws.com/js/app.js?v=1")
    assert (b.provider, b.name, b.base, b.objects) == ("s3", "example-assets", "https://example-assets.s3.amazonaws.com",
                                                       ["https://example-assets.s3.amazonaws.com/js/app.js"])
    b = cs.parse("https://s3.ap-northeast-1.amazonaws.com/example-assets/img/a.png")
    assert (b.name, b.base) == ("example-assets", "https://s3.ap-northeast-1.amazonaws.com/example-assets")
    b = cs.parse("https://exampleacct.blob.core.windows.net/media/a/b.png")
    assert (b.provider, b.name, b.key, b.objects) == ("azure", "media", "exampleacct",
                                                      ["https://exampleacct.blob.core.windows.net/media/a/b.png"])
    b = cs.parse("https://storage.cloud.google.com/example-bkt/x.css")
    assert (b.provider, b.name, b.host) == ("gcs", "example-bkt", "storage.googleapis.com")
    b = cs.parse("https://objectstorage.us-ashburn-1.oraclecloud.com/n/examplens/b/files/o/doc.pdf")
    assert (b.provider, b.name, b.key) == ("oracle", "files", "examplens")
    assert cs.parse("https://www.example.com/a.js") is None


def test_group_merges_objects_and_skips_others():
    buckets, other = cs.group(cs.read_urls(
        "# confirmed by owner 2026-11-29\n"
        "https://example-assets.s3.amazonaws.com/a.js, and https://example-assets.s3.amazonaws.com/b.js.\n"
        "https://www.example.com/x\n"))
    assert len(buckets) == 1 and len(buckets[0].objects) == 2
    assert other == ["https://www.example.com/x"]


NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def test_signed_urls():
    i = cs.signed_info("https://b.s3.amazonaws.com/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261128T000000Z"
                       "&X-Amz-Expires=604800&X-Amz-Signature=abcd", NOW)
    assert i["kind"] == "AWS SigV4" and "LONG-LIVED" in i["flags"]
    i = cs.signed_info("https://b.s3.amazonaws.com/k?X-Amz-Date=20261129T000000Z&X-Amz-Expires=300&X-Amz-Signature=x", NOW)
    assert "LONG-LIVED" not in i["flags"]
    i = cs.signed_info("https://a.blob.core.windows.net/c/k?sv=2022-11-02&ss=b&srt=sco&sp=rwdlac"
                       "&se=2027-12-31T00:00:00Z&st=2026-11-01T00:00:00Z&sig=SECRET", NOW)
    assert "LONG-LIVED" in i["flags"] and any("write" in f for f in i["flags"]) and any("account" in f for f in i["flags"])
    line = cs.signed_line("https://a.blob.core.windows.net/c/k?sig=SECRET&se=2027-12-31", i)
    assert "SECRET" not in line
    assert cs.signed_info("https://b.s3.amazonaws.com/k?v=1", NOW) is None


def fake(responses):
    sent = []

    def fetch(url, **kw):
        sent.append(url)
        for frag, ans in responses.items():
            if frag in url:
                return ans
        return Answer(403, body="<Error><Code>AccessDenied</Code></Error>")
    return fetch, sent


def test_probe_listable_s3(monkeypatch):
    fetch, sent = fake({"list-type=2": Answer(200, body="<ListBucketResult><Key>backup.sql</Key><Key>a.js</Key></ListBucketResult>"),
                        "?acl": Answer(200, body="<AccessControlPolicy><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>"
                                                 "</Grantee><Permission>READ</Permission></Grant></AccessControlPolicy>")})
    monkeypatch.setattr(cs, "_fetch", fetch)
    b = cs.parse("https://example-assets.s3.amazonaws.com/a.js")
    r = cs.probe(b)
    assert r["verdict"] == "LISTABLE" and r["keys"] == ["backup.sql", "a.js"]
    assert any("EVERYONE" in ln for ln in r["lines"])
    assert all(u.startswith("https://example-assets.s3.amazonaws.com/") for u in sent)


def test_probe_dangling_and_denied(monkeypatch):
    fetch, _ = fake({"list-type": Answer(404, body="<Error><Code>NoSuchBucket</Code></Error>")})
    monkeypatch.setattr(cs, "_fetch", fetch)
    assert cs.probe(cs.parse("https://gone-bucket.s3.amazonaws.com/a.js"))["verdict"] == "DANGLING"
    fetch, _ = fake({})
    monkeypatch.setattr(cs, "_fetch", fetch)
    assert cs.probe(cs.parse("https://example-assets.s3.amazonaws.com/a.js"))["verdict"] == "denied"


def test_probe_azure_and_gcs(monkeypatch):
    fetch, sent = fake({"comp=list": Answer(200, body='<EnumerationResults ContainerName="x"><Blobs><Blob><Name>s.pdf</Name></Blob></Blobs></EnumerationResults>')})
    monkeypatch.setattr(cs, "_fetch", fetch)
    r = cs.probe(cs.parse("https://exampleacct.blob.core.windows.net/media/a.png"))
    assert r["verdict"] == "LISTABLE" and r["keys"] == ["s.pdf"]
    fetch, sent = fake({"/iam": Answer(200, body='{"bindings":[{"role":"roles/storage.objectAdmin","members":["allUsers"]}]}')})
    monkeypatch.setattr(cs, "_fetch", fetch)
    r = cs.probe(cs.parse("https://storage.googleapis.com/example-bkt/x.css"))
    assert r["verdict"] == "PUBLIC-GRANT+WRITE"


def test_run_skips_unconfirmed_hosts(tmp_path, monkeypatch, capsys):
    fetch, sent = fake({})
    monkeypatch.setattr(cs, "_fetch", fetch)
    f = tmp_path / "urls.txt"
    f.write_text("https://example-assets.s3.amazonaws.com/a.js\nhttps://other-bucket.s3.amazonaws.com/b.js\n")
    assert cs.main(["--urls", str(f), "--allow-host", "example-assets.s3.amazonaws.com", "--all"]) == 0
    out = capsys.readouterr().out
    assert "NOT CONFIRMED, skipped: s3:other-bucket" in out
    assert sent and not any("other-bucket" in u for u in sent)


def test_run_list_sends_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cs, "_fetch", lambda *a, **k: pytest.fail("sent"))
    f = tmp_path / "urls.txt"
    f.write_text("https://example-assets.s3.amazonaws.com/a.js?X-Amz-Date=20261129T000000Z&X-Amz-Expires=604800&X-Amz-Signature=zz\n")
    assert cs.main(["--urls", str(f), "--allow-host", "*.s3.amazonaws.com", "--list"]) == 0
    out = capsys.readouterr().out
    assert "LONG-LIVED" in out and "zz" not in out and "s3:example-assets" in out
