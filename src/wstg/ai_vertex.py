"""Run the AI review through Vertex AI (Gemini), one request per WSTG test.

This is the automated counterpart of the evidence bundle (`ai_files.agent_bundle_zip`).
Instead of a human uploading a zip to a chat and typing "next" for each batch, the tool
calls the Gemini API directly for each test: it sends the test's prompt plus the full
evidence files the prompt references (no anonymization - this path is for the
organization's own, DPA-covered Vertex AI project), asks for only the
`{"wstg_review": {...}}` JSON, validates it, and writes it to
`_ai/answers/WSTG-XXXX-NN.json`, ready for `wstg ai-import`.

Cost comes from input tokens and the model's price, not the number of requests, so:

- `estimate()` counts the input tokens per test without calling the model, and (when
  prices are configured) shows a cost estimate, so an expensive run can be seen first.
- `--model` / WSTG_VERTEX_MODEL selects the model; the default is a low-cost tier.
- the evidence filter and `--limit` bound how many tests are sent.
- context caching: many tests reference the same big evidence (the browsing HAR, the crawl).
  `plan_cache` groups the tests by the big evidence they share; `run` uploads that shared
  evidence once per group as a Vertex context cache and each test of the group refers to it,
  so those tokens are billed at the cached-input price instead of the full price every time.
  A cache is deleted as soon as its group is done. Any cache failure falls back to the plain
  (inline) request, so caching can only lower the cost, never fail a run.

The Gemini client is injected (a small protocol with `count_tokens` and `generate`), so
the module is testable with a fake and the heavy `google-genai` SDK is imported lazily,
only when a real run is made.
"""
from __future__ import annotations

import mimetypes
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import compare
from . import ai_files
from . import ai_review
from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import targets as tmod
from .config import Config

# Evidence files inlined as text (JSON/HAR/HTML/... are all text); everything else that is
# an image is attached as bytes; any other binary is skipped (and noted).
_TEXT_SUFFIXES = ai_files.prompt.TEXT_SUFFIXES + (".har", ".jsonl")
_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")

# One API request carries one test, so the evidence it attaches is capped far below the whole
# bundle: a request must fit the model's context and upload in a sane time (big HARs are skipped,
# the prompt already carries their summary). Not the bundle's 200 MB.
REQUEST_MAX_FILE = 1_500_000      # per evidence file attached to one request
REQUEST_MAX_TOTAL = 3_000_000     # all evidence of one request together

# An evidence is worth a context cache when at least two tests of the run reference it and it is
# at least this big (approximate tokens). Vertex refuses a cache below its own minimum (1,024 to
# 4,096 tokens depending on the model); the local token count is rough, so the margin is wide.
CACHE_MIN_TOKENS = 8_192


class VertexError(Exception):
    pass


@dataclass
class Part:
    """One piece of a request: text, or binary bytes with a mime type."""
    text: str | None = None
    data: bytes | None = None
    mime: str = ""


@dataclass
class Request:
    test_id: str
    parts: list[Part]
    evidence: list[str] = field(default_factory=list)   # evidence ids attached
    ev_bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    # parts[1:1 + shared] are the evidence asked for with `first` (the cacheable prefix);
    # parts[0] is the prompt and the rest is the test's own evidence.
    shared: int = 0


def _evidence_footer(test_id: str, ev_ids: list[str]) -> str:
    lines = ["", "The evidence folders this test references are attached to this request as"
             " files (full content; each file starts with a `=== evidence/<id>/<file> ===`"
             " line, and some may come before this prompt). Where an excerpt above was cut,"
             " read the attached full file to decide."]
    lines += [f"- {eid}: files under evidence/{eid}/" for eid in ev_ids] or ["- (none attached)"]
    lines += ["", "Answer with only the JSON object described above"
              f' ({{"wstg_review": {{...}}}}) for {test_id}, as valid JSON.']
    return "\n".join(lines) + "\n"


def _evidence_blocks(eid: str, v: evmod.Version, *, scrub: bool, max_file: int,
                     memo: dict | None = None) -> tuple[list, list[str]]:
    """The attachable files of one evidence version: ([(rel, parts, bytes)], skipped notes).
    Depends only on the version (and scrub / the per-file cap), never on the test, so the same
    evidence gives byte-identical parts to every test - what a shared context cache needs.
    `memo` keeps the result across the tests of one run."""
    key = (eid, str(v.path), scrub, max_file)
    if memo is not None and key in memo:
        return memo[key]
    blocks, skipped = [], []
    for f in sorted(p for p in v.path.rglob("*") if p.is_file() and not p.is_symlink()):
        if f.name.startswith("."):
            continue
        size = f.stat().st_size
        rel = f"evidence/{eid}/{f.relative_to(v.path).as_posix()}"
        if size > max_file:
            skipped.append(f"{rel} ({size} bytes, over {max_file})")
            continue
        suffix = f.suffix.lower()
        if suffix in _TEXT_SUFFIXES:
            text = f.read_text(errors="replace")
            if scrub:
                text = ai_files.anon.scrub_secrets(text)
            blocks.append((rel, [Part(text=f"=== {rel} ===\n{text}")],
                           len(text.encode("utf-8", "replace"))))
        elif suffix in _IMAGE_SUFFIXES:
            mime = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
            blocks.append((rel, [Part(text=f"=== {rel} (image) ==="),
                                 Part(data=f.read_bytes(), mime=mime)], size))
        else:
            skipped.append(f"{rel} ({size} bytes, binary, not attached)")
    if memo is not None:
        memo[key] = (blocks, skipped)
    return blocks, skipped


def build_request(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
                  t: tmod.Target, test_id: str, steps: list[dict] | None = None, *,
                  scrub: bool = False, max_file: int = REQUEST_MAX_FILE,
                  max_total: int = REQUEST_MAX_TOTAL, run_auto: bool = True,
                  first: tuple[str, ...] = (), memo: dict | None = None) -> Request:
    """The prompt text plus the referenced evidence files, as parts for one Gemini call.
    Mirrors one test of `ai_files.bundle_items`: same prompt (host paths neutralized) and
    the same evidence files, but kept as parts instead of zip entries. With `run_auto=False`
    the prompt's auto-run output comes from the cache only (so an estimate never executes a
    slow analysis command).

    `first` names evidence ids to attach before the others, in that order. Their parts
    (`parts[1:1 + shared]`) depend only on those evidence versions, so every test asking for
    the same `first` gets the same prefix and can share one context cache."""
    steps = (ai_files.steps_for(cfg, db, cat, store, t, test_id, run_auto=run_auto)
             if steps is None else steps)
    raw = ai_files.build_prompt(cfg, db, cat, store, t, test_id, steps, for_file=True,
                                run_auto=run_auto)
    body = raw.split(ai_files.HOST_FOOTER, 1)[0].rstrip() + "\n"
    body = body.replace(str(cfg.evidence_root), "/evidence")
    refs = ai_files._referenced_evidence(steps, store)
    ev_ids = [eid for eid, _ in refs]
    # The prompt body carries evidence excerpts too, so scrub it as well as the attached files.
    if scrub:
        body = ai_files.anon.scrub_secrets(body)
    req = Request(test_id=test_id, parts=[Part(text=body + _evidence_footer(test_id, ev_ids))],
                  evidence=ev_ids)
    by_id = dict(refs)
    lead = [(eid, by_id[eid]) for eid in first if eid in by_id]
    rest = [r for r in refs if r[0] not in first]
    for i, (eid, v) in enumerate(lead + rest):
        blocks, skipped = _evidence_blocks(eid, v, scrub=scrub, max_file=max_file, memo=memo)
        req.skipped += skipped
        for rel, parts, size in blocks:
            if req.ev_bytes + size > max_total:
                req.skipped.append(f"{rel} (total size cap {max_total} reached)")
                continue
            req.parts += parts
            req.ev_bytes += size
        if i == len(lead) - 1:
            req.shared = len(req.parts) - 1
    return req


# What reading a token from a context cache costs, relative to sending it (Gemini 2.5: 10%).
# Only used to choose the caches; the money estimate uses the configured prices.
CACHE_READ_RATIO = 0.1


def plan_cache(refs: dict[str, list[tuple[str, evmod.Version]]], tokens,
               min_tokens: int = CACHE_MIN_TOKENS,
               read_ratio: float = CACHE_READ_RATIO) -> dict[str, tuple[str, ...]]:
    """Decide which tests share a context cache. `refs` maps each test to its referenced
    (evidence id, version); `tokens(eid, version)` gives the size of an evidence. Returns
    {test: evidence ids of its cached prefix} for the tests that get one.

    One request can use one cache, and a cache is one fixed prefix, so a test can read any
    cache whose evidence is a subset of its own big shared evidence (big: >= min_tokens;
    shared: used by two tests or more) and sends the rest inline. A cache costs its size once
    (the upload) and `read_ratio` of its size per test that reads it. The caches are chosen
    greedily by the tokens they save: candidates are the tests' own sets, the overlaps of two
    such sets, and each single evidence; the one that lowers the total most is added until
    none lowers it. So tests whose sets differ only by a small evidence share one cache of the
    common part instead of each uploading a near-copy. A cache needs two readers to pay off."""
    users: dict[tuple, int] = {}
    size: dict[tuple, int] = {}
    for rs in refs.values():
        for eid, v in rs:
            k = (eid, str(v.path))
            users[k] = users.get(k, 0) + 1
            if k not in size:
                size[k] = tokens(eid, v)
    heavy = {k for k in users if users[k] >= 2 and size[k] >= min_tokens}
    keys = {tid: frozenset(k for k in {(e, str(v.path)) for e, v in rs} if k in heavy)
            for tid, rs in refs.items()}
    keys = {tid: key for tid, key in keys.items() if key}
    own = set(keys.values())
    candidates = own | {a & b for a in own for b in own if a & b} | {frozenset([k]) for k in heavy}
    candidates = sorted(candidates, key=sorted)
    weight = {c: sum(size[k] for k in c) for c in candidates}

    def assign(chosen: list) -> dict[str, frozenset]:
        """Each test reads the biggest chosen cache it can (the one saving it most)."""
        out = {}
        for tid, key in keys.items():
            fits = [c for c in chosen if c <= key]
            if fits:
                out[tid] = max(fits, key=lambda c: (weight[c], sorted(c)))
        return out

    def saved(chosen: list) -> float:
        got = assign(chosen)
        return (sum(weight[c] * (1 - read_ratio) for c in got.values())
                - sum(weight[c] for c in set(got.values())))

    chosen: list = []
    best = 0.0
    while True:
        gains = [(saved(chosen + [c]), c) for c in candidates if c not in chosen]
        if not gains:
            break
        top, pick = max(gains, key=lambda g: g[0])       # first of equals: stable order
        if top <= best:
            break
        chosen.append(pick)
        best = top
    while True:                                          # a cache left with one reader goes
        got = assign(chosen)
        lonely = [c for c in chosen if sum(1 for x in got.values() if x == c) < 2]
        if not lonely:
            break
        chosen = [c for c in chosen if c not in lonely]
    return {tid: tuple(eid for eid, _ in sorted(c)) for tid, c in got.items()}


def _planned(cfg, db, cat, store, t, tests: list[str], *, scrub: bool, run_auto: bool,
             memo: dict) -> tuple[list[str], dict[str, list[dict]], dict[str, tuple[str, ...]]]:
    """(tests in send order, steps per test, cached-prefix evidence ids per test). Tests of one
    cache group are sent together, so a cache lives only as long as its group needs it."""
    steps = {tid: ai_files.steps_for(cfg, db, cat, store, t, tid, run_auto=run_auto)
             for tid in tests}
    if not cfg.vertex_cache:
        return tests, steps, {}
    refs = {tid: ai_files._referenced_evidence(steps[tid], store) for tid in tests}

    def tokens(eid, v):
        blocks, _ = _evidence_blocks(eid, v, scrub=scrub, max_file=REQUEST_MAX_FILE, memo=memo)
        return approx_tokens([p for _, parts, _ in blocks for p in parts])

    first = plan_cache(refs, tokens)
    lead: dict[tuple, int] = {}
    for i, tid in enumerate(tests):
        if tid in first:
            lead.setdefault(first[tid], i)
    order = sorted(tests, key=lambda tid: (lead.get(first.get(tid), tests.index(tid)),
                                           tests.index(tid)))
    return order, steps, first


def _cached_price(cfg: Config) -> float:
    """Price per 1,000,000 cached input tokens: configured, else 10% of the input price (the
    Gemini 2.5 cached-input discount)."""
    return cfg.vertex_cached_price or cfg.vertex_input_price * 0.1


def _cost(cfg: Config, in_tokens: int, out_tokens: int, cached_tokens: int = 0,
          cache_create_tokens: int = 0) -> float | None:
    """`in_tokens` includes `cached_tokens` (as the API reports it); those are billed at the
    cached price. Creating a cache is billed once at the normal input price. Cache storage
    (per token-hour) is not counted: caches are deleted when their group is done."""
    if not (cfg.vertex_input_price or cfg.vertex_output_price):
        return None
    fresh = max(0, in_tokens - cached_tokens) + cache_create_tokens
    return (fresh / 1e6 * cfg.vertex_input_price + cached_tokens / 1e6 * _cached_price(cfg)
            + out_tokens / 1e6 * cfg.vertex_output_price)


def _wanted_tests(cfg, db, cat, store, t, evidence, limit) -> list[str]:
    ids = ai_files.bundle_tests(cfg, db, cat, store, t, evidence)
    return ids[:limit] if limit else ids


def approx_tokens(parts: list[Part]) -> int:
    """A local, offline token estimate for a request: ~2.75 characters per token for text, a
    flat cost per image. The ratio is what a real run measured on this tool's evidence (HTML,
    JSON, HAR and headers tokenize far denser than prose: 4 chars/token was 45% too low).
    Rough on purpose - the real run reports the exact usage - but it needs no
    network, so `--estimate` neither uploads the evidence nor needs credentials."""
    n = 0
    for p in parts:
        if p.text is not None:
            n += max(1, len(p.text) * 4 // 11)
        elif p.data is not None:
            n += 300
    return n


def estimate(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
             t: tmod.Target, *, evidence: str = "complete", scrub: bool = False,
             limit: int | None = None) -> dict:
    """Estimate input tokens per test locally (no API call, so no large upload and no
    credentials needed). Returns {"tests": [{test, in_tokens, cached_tokens, ev_bytes, evidence,
    skipped}], "in_tokens", "cached_tokens", "caches", "cache_create_tokens", "model",
    "cost": float|None, "cost_no_cache", "currency", "approx": True}. `in_tokens` counts every
    token a test reads, `cached_tokens` the part of it read from a context cache, and
    `cache_create_tokens` the one-time upload of each cache. `cost` is the input-only estimate
    (output is unknown until the run); None when no prices are configured."""
    memo: dict = {}
    tests = _wanted_tests(cfg, db, cat, store, t, evidence, limit)
    # Cache-only prompt build: an estimate must not execute analysis commands.
    order, steps, first = _planned(cfg, db, cat, store, t, tests, scrub=scrub, run_auto=False,
                                   memo=memo)
    rows, total, cached_total, created = {}, 0, 0, {}
    for tid in order:
        req = build_request(cfg, db, cat, store, t, tid, steps[tid], scrub=scrub,
                            run_auto=False, first=first.get(tid, ()), memo=memo)
        n = approx_tokens(req.parts)
        cached = approx_tokens(req.parts[1:1 + req.shared]) if tid in first else 0
        if cached:
            created[first[tid]] = cached
        total += n
        cached_total += cached
        rows[tid] = {"test": tid, "in_tokens": n, "cached_tokens": cached,
                     "ev_bytes": req.ev_bytes, "evidence": req.evidence, "skipped": req.skipped}
    create = sum(created.values())
    return {"tests": [rows[tid] for tid in tests], "in_tokens": total,
            "cached_tokens": cached_total, "caches": len(created), "cache_create_tokens": create,
            "model": cfg.vertex_model, "approx": True,
            "cost": _cost(cfg, total, 0, cached_total, create),
            "cost_no_cache": _cost(cfg, total, 0), "currency": cfg.vertex_currency}


# Transient server/transport failures worth retrying: rate limit, backend overload, and the
# deadline/unavailable errors Vertex returns under load (e.g. 504 DEADLINE_EXCEEDED), which a
# same-sized request succeeds through on a second try.
_TRANSIENT = ("429", "500", "502", "503", "504", "deadline", "unavailable",
              "resource_exhausted", "resource exhausted", "overloaded", "internal error",
              "timed out", "timeout", "connection")


def _is_transient(exc: Exception) -> bool:
    return any(tok in str(exc).lower() for tok in _TRANSIENT)


def _generate_with_retries(client, model: str, parts, retries: int, on_retry=None,
                           cached: str | None = None):
    """Call client.generate, retrying a transient failure up to `retries` times with a short
    backoff. A non-transient error (e.g. invalid argument, auth) is raised on the first try."""
    attempts = max(1, retries + 1)
    err: Exception | None = None
    for attempt in range(attempts):
        try:
            if cached:
                return client.generate(model, parts, cached=cached)
            return client.generate(model, parts)
        except Exception as e:                       # noqa: BLE001 - any SDK/transport error
            err = e
            if attempt + 1 >= attempts or not _is_transient(e):
                raise
            if on_retry:
                on_retry(attempt + 1, attempts - 1, e)
            time.sleep(min(30, 5 * (attempt + 1)))
    raise err                                         # unreachable, keeps type checkers happy


# An error of a cached request that points at the cache itself (expired, deleted, refused):
# the same test is then sent again inline, and the cache is created again for the next test.
_CACHE_ERRORS = ("cache", "not_found", "not found", "404", "expired")


def run(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
        t: tmod.Target, client, actor: str, *, evidence: str = "complete", scrub: bool = False,
        limit: int | None = None, overwrite: bool = False, progress=None) -> dict:
    """Generate an answer for each wanted test and write it to _ai/answers/WSTG-XXXX-NN.json.
    A test whose answer file already exists is skipped unless `overwrite`. Each answer is
    validated (ai_review.parse) before it is written; an invalid answer is saved as
    `<test>.json.raw` and reported as an error, never overwriting a good answer.

    Tests that share big evidence are sent group by group through one context cache each
    (see `plan_cache`), when WSTG_VERTEX_CACHE is on and the client can create caches. A cache
    that cannot be created or used never fails a test: the request is sent inline instead.

    Returns {"results": [{test, status, in_tokens, cached_tokens, out_tokens, message}],
    "in_tokens", "cached_tokens", "cache_create_tokens", "caches", "out_tokens", "cost",
    "currency", "written", "errors"}."""
    answers = ai_files.folder(cfg, t) / "answers"
    answers.mkdir(mode=0o700, parents=True, exist_ok=True)

    def note(msg: str) -> None:
        if progress:
            progress(msg)

    results, pending = {}, []
    wanted = _wanted_tests(cfg, db, cat, store, t, evidence, limit)
    for tid in wanted:
        results[tid] = {"test": tid, "status": "error", "in_tokens": 0, "cached_tokens": 0,
                        "out_tokens": 0, "message": ""}
        if (answers / f"{tid}.json").exists() and not overwrite:
            results[tid].update(status="skipped", message="answer file exists (--overwrite to redo)")
        else:
            pending.append(tid)

    memo: dict = {}
    order, steps, first = _planned(cfg, db, cat, store, t, pending, scrub=scrub, run_auto=True,
                                   memo=memo)
    if not hasattr(client, "create_cache"):
        first = {}
    left: dict[tuple, int] = {}                    # tests still to send, per cache group
    for key in first.values():
        left[key] = left.get(key, 0) + 1
    caches: dict[tuple, str] = {}                  # live cache name per group
    creations: dict[tuple, int] = {}               # how often a group's cache was created
    in_tot = out_tot = cached_tot = create_tot = made = 0

    def drop(key: tuple) -> None:
        name = caches.pop(key, None)
        if name:
            try:
                client.delete_cache(name)
            except Exception as e:                   # noqa: BLE001 - it expires by its TTL anyway
                note(f"cache {name} not deleted ({e.__class__.__name__}); it expires by its TTL")

    def cache_for(key: tuple, parts: list[Part]) -> str | None:
        nonlocal create_tot, made
        if key in caches:
            return caches[key]
        if creations.get(key, 0) >= 2 or left[key] < 2:
            return None                              # failed twice, or nobody left to share with
        creations[key] = creations.get(key, 0) + 1
        try:
            name, n = client.create_cache(cfg.vertex_model, parts, cfg.vertex_cache_ttl)
        except Exception as e:                       # noqa: BLE001 - caching is only a saving
            creations[key] = 2
            note(f"context cache for {'+'.join(key)} not created, sending inline: {e}")
            return None
        caches[key] = name
        made += 1
        create_tot += int(n or 0) or approx_tokens(parts)
        note(f"context cache for {'+'.join(key)} created ({left[key]} test(s) will read it)")
        return name

    try:
        for tid in order:
            res = results[tid]
            note(tid)
            key = first.get(tid, ())
            req = build_request(cfg, db, cat, store, t, tid, steps[tid], scrub=scrub,
                                first=key, memo=memo)

            def _note_retry(n, of, e, _tid=tid):
                note(f"{_tid} retry {n}/{of} after {e.__class__.__name__}")

            name = cache_for(key, req.parts[1:1 + req.shared]) if key and req.shared else None
            try:
                if name:
                    try:
                        text, usage = _generate_with_retries(
                            client, cfg.vertex_model, req.parts[:1] + req.parts[1 + req.shared:],
                            cfg.vertex_retries, _note_retry, cached=name)
                    except Exception as e:           # noqa: BLE001 - any SDK/transport error
                        if not any(tok in str(e).lower() for tok in _CACHE_ERRORS):
                            raise
                        note(f"{tid} cached request failed ({e}); sending inline")
                        drop(key)
                        name = None
                if not name:
                    text, usage = _generate_with_retries(client, cfg.vertex_model, req.parts,
                                                         cfg.vertex_retries, _note_retry)
            except Exception as e:                   # noqa: BLE001 - any SDK/transport error
                res["message"] = f"generate failed: {e}"
                continue
            finally:
                if key:
                    left[key] -= 1
                    if left[key] <= 0:
                        drop(key)
            res["in_tokens"] = in_t = int(usage.get("in_tokens") or 0)
            res["out_tokens"] = out_t = int(usage.get("out_tokens") or 0)
            res["cached_tokens"] = c_t = int(usage.get("cached_tokens") or 0)
            in_tot += in_t
            out_tot += out_t
            cached_tot += c_t
            sc = cat.scenarios[tid]
            try:
                ai_review.parse(text, test_id=tid, target_name=t.name, step_count=len(sc.steps),
                                kinds=sc.finding_kinds or tuple(cat.finding_kinds))
            except ai_review.ReviewError as e:
                ai_files._write(answers / f"{tid}.json.raw", text)
                res["message"] = f"invalid answer, saved {tid}.json.raw: {e}"
                continue
            ai_files._write(answers / f"{tid}.json", text)
            compare.record_model(answers, tid, cfg.vertex_model)   # for the comparison of two tags
            res.update(status="written", message=f"{in_t} in ({c_t} cached) / {out_t} out tokens"
                       if c_t else f"{in_t} in / {out_t} out tokens")
    finally:
        for key in list(caches):                     # an interrupted run leaves no cache behind
            drop(key)
    rows = [results[tid] for tid in wanted]
    written = sum(1 for r in rows if r["status"] == "written")
    errors = sum(1 for r in rows if r["status"] == "error")
    return {"results": rows, "in_tokens": in_tot, "out_tokens": out_tot,
            "cached_tokens": cached_tot, "cache_create_tokens": create_tot,
            "caches": made,
            "cost": _cost(cfg, in_tot, out_tot, cached_tot, create_tot),
            "currency": cfg.vertex_currency, "written": written, "errors": errors}


# ---- the real Vertex AI client (lazy, SDK-backed) -------------------------------

_PROXY_OFF = ("direct", "none", "off", "no", "false")


def proxy_client_args(cfg: Config, env: dict | None = None) -> dict:
    """httpx client kwargs for the Gemini client. The SDK's own env-proxy code path is
    rejected by some proxies (a CONNECT that returns 503), while the same proxy works when
    passed explicitly, so we always set the proxy ourselves and turn off `trust_env`:

    - WSTG_VERTEX_PROXY set to a URL  -> use that proxy
    - unset/empty                     -> use the environment's https_proxy/http_proxy, explicitly
    - "direct"/"none"/"off"           -> no proxy (ignore the environment proxy)
    """
    env = os.environ if env is None else env
    raw = (cfg.vertex_proxy or "").strip()
    if raw.lower() in _PROXY_OFF:
        proxy = None
    elif raw:
        proxy = raw
    else:
        proxy = (env.get("https_proxy") or env.get("HTTPS_PROXY")
                 or env.get("http_proxy") or env.get("HTTP_PROXY") or None)
    args: dict = {"trust_env": False}
    if proxy:
        args["proxy"] = proxy
    return args


class VertexClient:
    """Adapts google-genai to the (count_tokens, generate) seam `estimate`/`run` use.
    Imported and constructed only for a real run; tests inject a fake instead."""

    def __init__(self, cfg: Config):
        if not cfg.vertex_project:
            raise VertexError("WSTG_VERTEX_PROJECT is not set (the Google Cloud project for Vertex AI)")
        try:
            from google import genai
        except ImportError as e:
            raise VertexError("the google-genai package is not installed; run `uv sync`") from e
        self._genai = genai
        http_options = genai.types.HttpOptions(
            client_args=proxy_client_args(cfg),
            timeout=max(1, int(cfg.vertex_timeout)) * 1000)   # HttpOptions.timeout is milliseconds
        self._client = genai.Client(vertexai=True, project=cfg.vertex_project,
                                    location=cfg.vertex_location, http_options=http_options)

    def _contents(self, parts: list[Part]):
        types = self._genai.types
        out = []
        for p in parts:
            if p.data is not None:
                out.append(types.Part.from_bytes(data=p.data, mime_type=p.mime))
            else:
                out.append(p.text or "")
        return out

    def count_tokens(self, model: str, parts: list[Part]) -> int:
        r = self._client.models.count_tokens(model=model, contents=self._contents(parts))
        return int(getattr(r, "total_tokens", 0) or 0)

    def create_cache(self, model: str, parts: list[Part], ttl: int) -> tuple[str, int]:
        """Upload `parts` as a context cache living `ttl` seconds. Returns (cache name, cached
        token count). The cache is read by `generate(..., cached=name)` with the same model."""
        types = self._genai.types
        content = types.Content(role="user", parts=[
            types.Part.from_bytes(data=p.data, mime_type=p.mime) if p.data is not None
            else types.Part.from_text(text=p.text or "") for p in parts])
        c = self._client.caches.create(model=model, config=types.CreateCachedContentConfig(
            contents=[content], ttl=f"{max(60, int(ttl))}s", display_name="wstg ai-run"))
        usage = getattr(c, "usage_metadata", None)
        return c.name, int(getattr(usage, "total_token_count", 0) or 0)

    def delete_cache(self, name: str) -> None:
        self._client.caches.delete(name=name)

    def generate(self, model: str, parts: list[Part],
                 cached: str | None = None) -> tuple[str, dict]:
        """`cached` names a context cache whose content comes before `parts`."""
        types = self._genai.types
        r = self._client.models.generate_content(
            model=model, contents=self._contents(parts),
            config=types.GenerateContentConfig(response_mime_type="application/json",
                                               temperature=0, cached_content=cached or None))
        usage = getattr(r, "usage_metadata", None)
        return (r.text or ""), {
            "in_tokens": getattr(usage, "prompt_token_count", 0) if usage else 0,
            "cached_tokens": getattr(usage, "cached_content_token_count", 0) if usage else 0,
            # thinking tokens are billed as output too
            "out_tokens": ((getattr(usage, "candidates_token_count", 0) or 0)
                           + (getattr(usage, "thoughts_token_count", 0) or 0)) if usage else 0,
        }
