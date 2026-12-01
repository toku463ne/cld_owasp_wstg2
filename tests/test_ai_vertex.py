import json
import re
from dataclasses import replace

from wstg import ai_vertex
from wstg import catalog as catmod
from wstg import evidence as evmod
from wstg import targets as tm

import pytest


def _commit(store, t, eid, files):
    tmp = store.begin(t, eid)
    items = []
    for name, content in files.items():
        (tmp / name).write_text(content)
        items.append(evmod.Item("text", name, "", 0))
    return store.commit(t, eid, tmp, source="auto", actor="test", summary="collected",
                        items=items, extra_meta={"argv": ["curl", "https://www.example.com/"], "exit_code": 0})


@pytest.fixture
def env(cfg, db):
    tm.create(db, cfg, "example.com", "domain")
    t = tm.create(db, cfg, "www.example.com", "fqdn", parent="example.com")
    return t, catmod.load(), evmod.Store(cfg, db)


class FakeClient:
    """Builds a valid answer for whatever test the prompt is for, so run() can be driven
    without the SDK. count_tokens is a rough char-based proxy."""

    def __init__(self, cat, *, bad=False):
        self.cat, self.bad = cat, bad
        self.generated = []

    def count_tokens(self, model, parts):
        return sum(len(p.text or "") + len(p.data or b"") for p in parts) // 4

    def _answer(self, test_id, target):
        sc = self.cat.scenarios[test_id]
        return json.dumps({"wstg_review": {
            "test": test_id, "target": target, "overall": "-", "summary": "reviewed",
            "steps": [{"step": i + 1, "verdict": "-", "reason": "n/a"} for i in range(len(sc.steps))],
            "findings": []}})

    def generate(self, model, parts):
        self.generated.append(model)
        if self.bad:
            return "not valid json at all", {"in_tokens": 10, "out_tokens": 2}
        text = parts[0].text
        tid = re.search(r"Test: (WSTG-[A-Z]+-\d+)", text).group(1)
        target = re.search(r"Target: (\S+)", text).group(1)
        return self._answer(tid, target), {"in_tokens": 100, "out_tokens": 40}


def test_build_request_has_prompt_and_full_evidence(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https",
            {"stdout.txt": "HTTP/1.1 200 OK\nSet-Cookie: SID=abc123secret; Secure\n",
             "body.html": "<title>Example</title>"})
    # WSTG-INFO-02 references http-root-https; find it via the bundle test list.
    tid = "WSTG-INFO-02"
    req = ai_vertex.build_request(cfg, db, cat, store, t, tid)
    assert req.test_id == tid
    prompt_part = req.parts[0].text
    # Identity is kept; the host-absolute evidence root is neutralized to /evidence.
    assert "www.example.com" in prompt_part and str(cfg.evidence_root) not in prompt_part
    # The full evidence file is attached as its own text part (not an excerpt), token value kept.
    joined = "\n".join(p.text or "" for p in req.parts)
    assert "=== evidence/http-root-https/stdout.txt ===" in joined
    assert "SID=abc123secret" in joined
    assert "http-root-https" in req.evidence and req.ev_bytes > 0


def test_build_request_scrub_redacts_evidence(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "Set-Cookie: SID=abc123secret; Secure\n"})
    req = ai_vertex.build_request(cfg, db, cat, store, t, "WSTG-INFO-02", scrub=True)
    joined = "\n".join(p.text or "" for p in req.parts)
    assert "abc123secret" not in joined and "SID=[REDACTED]" in joined


def test_estimate_is_local_and_needs_no_client(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})
    # No client argument: the estimate is computed locally, so it sends nothing.
    est = ai_vertex.estimate(cfg, db, cat, store, t, evidence="all", limit=3)
    assert len(est["tests"]) == 3 and est["in_tokens"] > 0 and est["approx"] is True
    assert est["model"] == cfg.vertex_model and est["cost"] is None   # no prices configured


def test_estimate_cost_uses_configured_prices(cfg, db, env):
    t, cat, store = env
    cfg = replace(cfg, vertex_input_price=2.0, vertex_currency="JPY")
    est = ai_vertex.estimate(cfg, db, cat, store, t, evidence="all", limit=1)
    assert est["currency"] == "JPY"
    assert est["cost"] == pytest.approx(est["in_tokens"] / 1e6 * 2.0)


def test_run_writes_answers_and_skips_existing(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})
    client = FakeClient(cat)
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="all", limit=2)
    assert res["written"] == 2 and res["errors"] == 0 and res["in_tokens"] == 200
    answers = ai_vertex.ai_files.folder(cfg, t) / "answers"
    written = sorted(p.name for p in answers.glob("WSTG-*.json"))
    assert len(written) == 2
    first = json.loads((answers / written[0]).read_text())
    assert first["wstg_review"]["target"] == "www.example.com"

    # A second run skips the files that already exist, and sends nothing for them.
    client2 = FakeClient(cat)
    res2 = ai_vertex.run(cfg, db, cat, store, t, client2, "cli", evidence="all", limit=2)
    assert res2["written"] == 0 and all(x["status"] == "skipped" for x in res2["results"])
    assert client2.generated == []

    # --overwrite redoes them.
    client3 = FakeClient(cat)
    res3 = ai_vertex.run(cfg, db, cat, store, t, client3, "cli", evidence="all", limit=2, overwrite=True)
    assert res3["written"] == 2 and len(client3.generated) == 2


def test_proxy_client_args_prefers_explicit_then_env_then_direct(cfg):
    e = {"https_proxy": "http://p:3128"}
    # Unset WSTG_VERTEX_PROXY: use the environment proxy, but passed explicitly (trust_env off).
    assert ai_vertex.proxy_client_args(cfg, e) == {"trust_env": False, "proxy": "http://p:3128"}
    # An explicit value wins over the environment.
    assert ai_vertex.proxy_client_args(replace(cfg, vertex_proxy="http://q:8080"), e) == {
        "trust_env": False, "proxy": "http://q:8080"}
    # "direct" ignores the environment proxy and goes direct.
    assert ai_vertex.proxy_client_args(replace(cfg, vertex_proxy="direct"), e) == {"trust_env": False}
    # No proxy anywhere: direct.
    assert ai_vertex.proxy_client_args(cfg, {}) == {"trust_env": False}


class FlakyClient(FakeClient):
    """Raises `fail_with` on the first `fails` generate calls, then behaves normally."""

    def __init__(self, cat, *, fails, fail_with):
        super().__init__(cat)
        self.fails, self.fail_with, self.calls = fails, fail_with, 0

    def generate(self, model, parts):
        self.calls += 1
        if self.calls <= self.fails:
            raise RuntimeError(self.fail_with)
        return super().generate(model, parts)


def test_is_transient_matches_server_deadline_and_overload():
    assert ai_vertex._is_transient(RuntimeError("504 DEADLINE_EXCEEDED"))
    assert ai_vertex._is_transient(RuntimeError("503 UNAVAILABLE, overloaded"))
    assert ai_vertex._is_transient(RuntimeError("429 RESOURCE_EXHAUSTED"))
    assert not ai_vertex._is_transient(RuntimeError("400 INVALID_ARGUMENT: bad request"))
    assert not ai_vertex._is_transient(RuntimeError("403 PERMISSION_DENIED"))


def test_run_retries_a_transient_error_then_succeeds(cfg, db, env, monkeypatch):
    monkeypatch.setattr(ai_vertex.time, "sleep", lambda *_: None)
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": "HTTP/1.1 200 OK\n"})
    client = FlakyClient(cat, fails=1, fail_with="504 DEADLINE_EXCEEDED")
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="all", limit=1)
    assert res["written"] == 1 and res["errors"] == 0 and client.calls == 2


def test_run_does_not_retry_a_non_transient_error(cfg, db, env, monkeypatch):
    monkeypatch.setattr(ai_vertex.time, "sleep", lambda *_: None)
    t, cat, store = env
    client = FlakyClient(cat, fails=5, fail_with="400 INVALID_ARGUMENT")
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="all", limit=1)
    assert res["errors"] == 1 and client.calls == 1 and "INVALID_ARGUMENT" in res["results"][0]["message"]


def test_run_gives_up_after_configured_retries(cfg, db, env, monkeypatch):
    monkeypatch.setattr(ai_vertex.time, "sleep", lambda *_: None)
    cfg = replace(cfg, vertex_retries=2)
    t, cat, store = env
    client = FlakyClient(cat, fails=9, fail_with="504 DEADLINE_EXCEEDED")
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="all", limit=1)
    assert res["errors"] == 1 and client.calls == 3   # 1 try + 2 retries


def test_run_saves_raw_and_errors_on_invalid_json(cfg, db, env):
    t, cat, store = env
    client = FakeClient(cat, bad=True)
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="all", limit=1)
    assert res["written"] == 0 and res["errors"] == 1
    answers = ai_vertex.ai_files.folder(cfg, t) / "answers"
    raws = list(answers.glob("WSTG-*.json.raw"))
    assert len(raws) == 1 and not list(answers.glob("WSTG-*.json"))   # no good answer written
    assert "invalid answer" in res["results"][0]["message"]
