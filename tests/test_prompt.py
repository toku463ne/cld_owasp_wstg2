import json

from wstg import prompt


def _har(path, n):
    entries = [{"request": {"method": "GET", "url": f"https://www.example.com/p{i}"},
                "response": {"status": 200, "content": {"mimeType": "text/html"}}}
               for i in range(n)]
    path.write_text(json.dumps({"log": {"entries": entries}}))


def test_har_summary_parses_once_and_caches(tmp_path, monkeypatch):
    prompt._har_lines_cache.clear()
    har = tmp_path / "browse.har"
    _har(har, 5)
    calls = []
    real = prompt.json.loads
    monkeypatch.setattr(prompt.json, "loads", lambda s, *a, **k: calls.append(1) or real(s, *a, **k))

    first = prompt.har_summary(har, [60000])
    assert any("GET https://www.example.com/p0" in ln for ln in first)
    # A second prompt (fresh budget) reuses the cached parse: no second json.loads of the HAR.
    prompt.har_summary(har, [60000])
    assert len(calls) == 1

    # A new capture version (different mtime/size) is parsed again.
    _har(har, 6)
    prompt.har_summary(har, [60000])
    assert len(calls) == 2


def test_har_summary_budget_truncates(tmp_path):
    prompt._har_lines_cache.clear()
    har = tmp_path / "browse.har"
    _har(har, 50)
    out = prompt.har_summary(har, [40])   # tiny budget
    assert out[-1] == "[... more requests not included]" and len(out) < 50


def test_har_summary_skips_oversized_file(tmp_path, monkeypatch):
    prompt._har_lines_cache.clear()
    monkeypatch.setattr(prompt, "HAR_MAX_BYTES", 10)
    har = tmp_path / "browse.har"
    _har(har, 3)
    out = prompt.har_summary(har, [60000])
    assert len(out) == 1 and "too large to summarize" in out[0]


def test_listing_points_at_unindexed_response_files(tmp_path):
    from wstg import evidence as evmod
    vdir = tmp_path / "katana-crawl" / "v1"
    (vdir / "responses").mkdir(parents=True)
    (vdir / "katana.txt").write_text("https://www.example.com/a\n")
    (vdir / "meta.json").write_text("{}")                      # metadata, not listed
    for i in range(252):
        (vdir / "responses" / f"r{i}.txt").write_text("x" * 100)
    (vdir / "extra.log").write_text("y" * 50)                  # a loose unindexed file, named
    item = evmod.Item(type="text", file="katana.txt", sha256="", size=30)
    version = evmod.Version(target="www.example.com", evidence_id="katana-crawl",
                            version=1, path=vdir, meta={}, items=[item])
    lines = prompt._listing("katana-crawl", version)
    text = "\n".join(lines)
    assert "katana.txt (30 B)" in text
    assert "evidence/katana-crawl/responses/: 252 file(s)" in text
    assert "extra.log" in text and "meta.json" not in text
