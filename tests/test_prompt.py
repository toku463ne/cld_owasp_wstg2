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
