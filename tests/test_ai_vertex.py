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


# ---- context caching -------------------------------------------------------------

BIG = "HTTP/1.1 200 OK\n" + "X-Filler: 0123456789abcdef\n" * 2000      # ~13,500 approx tokens


class CachingClient(FakeClient):
    """A fake with the cache seam: records what was cached and what each request carried."""

    def __init__(self, cat, *, create_fails=False, cached_fails_with=None):
        super().__init__(cat)
        self.create_fails, self.cached_fails_with = create_fails, cached_fails_with
        self.caches, self.deleted, self.requests = {}, [], []

    def create_cache(self, model, parts, ttl):
        if self.create_fails:
            raise RuntimeError("400 INVALID_ARGUMENT: cached content is too small")
        name = f"cachedContents/{len(self.caches) + 1}"
        self.caches[name] = list(parts)
        return name, 5000

    def delete_cache(self, name):
        self.deleted.append(name)

    def generate(self, model, parts, cached=None):
        if cached and self.cached_fails_with:
            raise RuntimeError(self.cached_fails_with)
        self.requests.append((cached, list(parts)))
        text, usage = super().generate(model, parts)
        # like the API, in_tokens counts the cached tokens too
        return text, dict(usage, in_tokens=5100 if cached else 100,
                          cached_tokens=5000 if cached else 0)


class _V:
    def __init__(self, path):
        self.path = path


def test_plan_cache_groups_tests_by_shared_big_evidence():
    har, crawl, small, own = _V("/e/har/1"), _V("/e/crawl/1"), _V("/e/small/1"), _V("/e/own/1")
    size = {"har": 50_000, "crawl": 30_000, "small": 100, "own": 90_000}
    refs = {
        "T1": [("har", har), ("small", small)],
        "T2": [("small", small), ("har", har)],
        "T3": [("har", har), ("crawl", crawl)],          # alone with har+crawl: joins the har group
        "T4": [("own", own)],                             # big but used by one test only
        "T5": [("small", small)],                         # shared but too small
    }
    plan = ai_vertex.plan_cache(refs, lambda eid, v: size[eid], min_tokens=8_000)
    assert plan == {"T1": ("har",), "T2": ("har",), "T3": ("har",)}

    # A second har+crawl test: a separate har+crawl cache would upload har again, which costs
    # more than sending the smaller crawl inline twice, so all four read the har cache.
    refs["T6"] = [("crawl", crawl), ("har", har)]
    plan = ai_vertex.plan_cache(refs, lambda eid, v: size[eid], min_tokens=8_000)
    assert {plan[x] for x in ("T1", "T2", "T3", "T6")} == {("har",)}

    # With many har+crawl tests the bigger cache pays off, next to the har one.
    for n in (7, 8, 9):
        refs[f"T{n}"] = [("har", har), ("crawl", crawl)]
    plan = ai_vertex.plan_cache(refs, lambda eid, v: size[eid], min_tokens=8_000)
    assert plan["T3"] == plan["T6"] == plan["T9"] == ("crawl", "har") and plan["T1"] == ("har",)

    # A single test is never cached: the cache would cost the full price and save nothing.
    assert ai_vertex.plan_cache({"T1": refs["T1"]}, lambda eid, v: size[eid]) == {}


def test_plan_cache_shares_the_common_part_of_near_identical_sets():
    """Tests whose big evidence differs only by a small extra must not each upload a copy."""
    crawl, a, b, c = (_V(f"/e/{n}/1") for n in ("crawl", "a", "b", "c"))
    size = {"crawl": 680_000, "a": 21_000, "b": 9_000, "c": 23_000}
    refs = {f"C{i}": [("crawl", crawl)] for i in range(10)}
    refs.update({f"A{i}": [("crawl", crawl), ("a", a)] for i in range(8)})
    refs.update({f"B{i}": [("b", b), ("crawl", crawl)] for i in range(4)})
    refs.update({"AB": [("crawl", crawl), ("a", a), ("b", b)]})
    refs.update({f"S{i}": [("c", c)] for i in range(2)})
    plan = ai_vertex.plan_cache(refs, lambda eid, v: size[eid])
    assert {plan[t] for t in refs if not t.startswith("S")} == {("crawl",)}
    assert plan["S0"] == plan["S1"] == ("c",)
    assert len(set(plan.values())) == 2                  # crawl is uploaded once, not four times


def test_build_request_first_gives_every_test_the_same_prefix(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG, "body.html": "<title>Example</title>"})
    memo = {}
    a = ai_vertex.build_request(cfg, db, cat, store, t, "WSTG-CONF-10",
                                first=("http-root-https",), memo=memo)
    b = ai_vertex.build_request(cfg, db, cat, store, t, "WSTG-INFO-10",
                                first=("http-root-https",), memo=memo)
    assert a.shared == b.shared == 3            # stdout.txt, body.html and the meta.json
    pa, pb = a.parts[1:1 + a.shared], b.parts[1:1 + b.shared]
    assert [p.text for p in pa] == [p.text for p in pb]
    assert all(p.text.startswith("=== evidence/http-root-https/") for p in pa)
    # Without `first`, nothing is marked as shared and the content is the same as before.
    plain = ai_vertex.build_request(cfg, db, cat, store, t, "WSTG-CONF-10")
    assert plain.shared == 0 and plain.ev_bytes == a.ev_bytes


def _shared_tests(cfg, db, cat, store, t):
    est = ai_vertex.estimate(cfg, db, cat, store, t, evidence="any")
    return est, [r["test"] for r in est["tests"] if r["cached_tokens"]]


def test_estimate_counts_cached_tokens_and_a_lower_cost(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    cfg = replace(cfg, vertex_input_price=1.0)
    est, shared = _shared_tests(cfg, db, cat, store, t)
    assert len(shared) >= 2 and est["caches"] == 1
    assert est["cache_create_tokens"] * len(shared) == est["cached_tokens"]
    assert est["cost"] < est["cost_no_cache"] == pytest.approx(est["in_tokens"] / 1e6)
    # cached tokens at 10% of the input price, plus one upload of the cache at the full price
    fresh = est["in_tokens"] - est["cached_tokens"] + est["cache_create_tokens"]
    assert est["cost"] == pytest.approx((fresh + est["cached_tokens"] * 0.1) / 1e6)
    # An explicit cached price wins; turning the cache off gives the plain cost.
    dear = ai_vertex.estimate(replace(cfg, vertex_cached_price=0.5), db, cat, store, t, evidence="any")
    assert dear["cost"] == pytest.approx((fresh + est["cached_tokens"] * 0.5) / 1e6)
    off = ai_vertex.estimate(replace(cfg, vertex_cache=False), db, cat, store, t, evidence="any")
    assert off["caches"] == 0 and off["cached_tokens"] == 0 and off["cost"] == off["cost_no_cache"]


def test_run_sends_shared_evidence_once_through_a_cache(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    _, shared = _shared_tests(cfg, db, cat, store, t)
    client = CachingClient(cat)
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="any")
    assert res["errors"] == 0 and res["written"] == len(res["results"])
    # One cache, holding the big evidence, read by every test that shares it, then deleted.
    assert res["caches"] == 1 and list(client.caches) == ["cachedContents/1"]
    assert any(BIG in p.text for p in client.caches["cachedContents/1"])
    cached = [parts for name, parts in client.requests if name]
    assert len(cached) == len(shared)
    assert all(BIG not in (p.text or "") for parts in cached for p in parts)
    assert all("Test: WSTG-" in parts[0].text for parts in cached)   # the prompt still leads
    assert client.deleted == ["cachedContents/1"]
    assert res["cached_tokens"] == 5000 * len(shared) and res["cache_create_tokens"] == 5000
    assert {r["test"] for r in res["results"] if r["cached_tokens"]} == set(shared)


def test_run_cost_bills_cached_tokens_at_the_cached_price(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    cfg = replace(cfg, vertex_input_price=1.0, vertex_output_price=2.0)
    res = ai_vertex.run(cfg, db, cat, store, t, CachingClient(cat), "cli", evidence="any")
    fresh = res["in_tokens"] - res["cached_tokens"] + res["cache_create_tokens"]
    assert res["cost"] == pytest.approx(
        (fresh + res["cached_tokens"] * 0.1 + res["out_tokens"] * 2.0) / 1e6)


def test_run_falls_back_inline_when_the_cache_cannot_be_created(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    _, shared = _shared_tests(cfg, db, cat, store, t)
    client = CachingClient(cat, create_fails=True)
    notes = []
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="any", progress=notes.append)
    assert res["errors"] == 0 and res["caches"] == 0 and res["cached_tokens"] == 0
    assert all(name is None for name, _ in client.requests)
    inline = [parts for _, parts in client.requests if any(BIG in (p.text or "") for p in parts)]
    assert len(inline) == len(shared)                      # the evidence still reaches the model
    assert sum("not created" in n for n in notes) == 1     # tried once, not once per test


def test_run_resends_inline_when_the_cache_is_gone(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    client = CachingClient(cat, cached_fails_with="404 NOT_FOUND: cached content expired")
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="any")
    assert res["errors"] == 0 and res["written"] == len(res["results"])
    assert all(name is None for name, _ in client.requests)
    assert len(client.caches) == 2                         # created again once, then given up
    assert sorted(client.deleted) == sorted(client.caches)  # none left behind


def test_run_does_not_resend_inline_on_an_unrelated_error(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    _, shared = _shared_tests(cfg, db, cat, store, t)
    client = CachingClient(cat, cached_fails_with="400 INVALID_ARGUMENT: blocked by safety")
    res = ai_vertex.run(cfg, db, cat, store, t, client, "cli", evidence="any")
    assert res["errors"] == len(shared)
    assert all(BIG not in (p.text or "") for _, parts in client.requests for p in parts)
    assert client.deleted == ["cachedContents/1"]


def test_run_without_cache_support_or_with_cache_off_sends_inline(cfg, db, env):
    t, cat, store = env
    _commit(store, t, "http-root-https", {"stdout.txt": BIG})
    res = ai_vertex.run(cfg, db, cat, store, t, FakeClient(cat), "cli", evidence="any")
    assert res["errors"] == 0 and res["caches"] == 0        # a client with no create_cache
    client = CachingClient(cat)
    res = ai_vertex.run(replace(cfg, vertex_cache=False), db, cat, store, t, client, "cli",
                        evidence="any", overwrite=True)
    assert res["errors"] == 0 and client.caches == {} and res["cached_tokens"] == 0
