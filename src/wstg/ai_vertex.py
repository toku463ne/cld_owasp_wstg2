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


def _evidence_footer(test_id: str, ev_ids: list[str]) -> str:
    lines = ["", "The evidence folders this test references are attached below as files"
             " (full content, in order). Where an excerpt above was cut, read the attached"
             " full file to decide."]
    lines += [f"- {eid}: files under evidence/{eid}/" for eid in ev_ids] or ["- (none attached)"]
    lines += ["", "Answer with only the JSON object described above"
              f' ({{"wstg_review": {{...}}}}) for {test_id}, as valid JSON.']
    return "\n".join(lines) + "\n"


def build_request(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
                  t: tmod.Target, test_id: str, steps: list[dict] | None = None, *,
                  scrub: bool = False, max_file: int = REQUEST_MAX_FILE,
                  max_total: int = REQUEST_MAX_TOTAL, run_auto: bool = True) -> Request:
    """The prompt text plus the referenced evidence files, as parts for one Gemini call.
    Mirrors one test of `ai_files.bundle_items`: same prompt (host paths neutralized) and
    the same evidence files, but kept as parts instead of zip entries. With `run_auto=False`
    the prompt's auto-run output comes from the cache only (so an estimate never executes a
    slow analysis command)."""
    steps = (ai_files.steps_for(cfg, db, cat, store, t, test_id, run_auto=run_auto)
             if steps is None else steps)
    raw = ai_files.build_prompt(cfg, db, cat, store, t, test_id, steps, for_file=True,
                                run_auto=run_auto)
    body = raw.split(ai_files.HOST_FOOTER, 1)[0].rstrip() + "\n"
    body = body.replace(str(cfg.evidence_root), "/evidence")
    refs = ai_files._referenced_evidence(steps, store)
    ev_ids = [eid for eid, _ in refs]

    def maybe_scrub_text(text: str) -> str:
        return ai_files.anon.scrub_secrets(text) if scrub else text

    # The prompt body carries evidence excerpts too, so scrub it as well as the attached files.
    req = Request(test_id=test_id,
                  parts=[Part(text=maybe_scrub_text(body) + _evidence_footer(test_id, ev_ids))],
                  evidence=ev_ids)
    for eid, v in refs:
        for f in sorted(p for p in v.path.rglob("*") if p.is_file() and not p.is_symlink()):
            if f.name.startswith("."):
                continue
            size = f.stat().st_size
            rel = f"evidence/{eid}/{f.relative_to(v.path).as_posix()}"
            if size > max_file:
                req.skipped.append(f"{rel} ({size} bytes, over {max_file})")
                continue
            if req.ev_bytes + size > max_total:
                req.skipped.append(f"{rel} (total size cap {max_total} reached)")
                continue
            suffix = f.suffix.lower()
            if suffix in _TEXT_SUFFIXES:
                text = maybe_scrub_text(f.read_text(errors="replace"))
                req.parts.append(Part(text=f"=== {rel} ===\n{text}"))
                req.ev_bytes += len(text.encode("utf-8", "replace"))
            elif suffix in _IMAGE_SUFFIXES:
                data = f.read_bytes()
                mime = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
                req.parts.append(Part(text=f"=== {rel} (image) ==="))
                req.parts.append(Part(data=data, mime=mime))
                req.ev_bytes += size
            else:
                req.skipped.append(f"{rel} ({size} bytes, binary, not attached)")
    return req


def _cost(cfg: Config, in_tokens: int, out_tokens: int) -> float | None:
    if not (cfg.vertex_input_price or cfg.vertex_output_price):
        return None
    return in_tokens / 1e6 * cfg.vertex_input_price + out_tokens / 1e6 * cfg.vertex_output_price


def _wanted_tests(cfg, db, cat, store, t, evidence, limit) -> list[str]:
    ids = ai_files.bundle_tests(cfg, db, cat, store, t, evidence)
    return ids[:limit] if limit else ids


def approx_tokens(parts: list[Part]) -> int:
    """A local, offline token estimate for a request: ~4 characters per token for text, a flat
    cost per image. Rough on purpose - the real run reports the exact usage - but it needs no
    network, so `--estimate` neither uploads the evidence nor needs credentials."""
    n = 0
    for p in parts:
        if p.text is not None:
            n += max(1, len(p.text) // 4)
        elif p.data is not None:
            n += 300
    return n


def estimate(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
             t: tmod.Target, *, evidence: str = "complete", scrub: bool = False,
             limit: int | None = None) -> dict:
    """Estimate input tokens per test locally (no API call, so no large upload and no
    credentials needed). Returns {"tests": [{test, in_tokens, ev_bytes, evidence, skipped}],
    "in_tokens", "model", "cost": float|None, "currency", "approx": True}. `cost` is the
    input-only estimate (output is unknown until the run); None when no prices are configured."""
    rows, total = [], 0
    for tid in _wanted_tests(cfg, db, cat, store, t, evidence, limit):
        # Cache-only prompt build: an estimate must not execute analysis commands.
        req = build_request(cfg, db, cat, store, t, tid, scrub=scrub, run_auto=False)
        n = approx_tokens(req.parts)
        total += n
        rows.append({"test": tid, "in_tokens": n, "ev_bytes": req.ev_bytes,
                     "evidence": req.evidence, "skipped": req.skipped})
    return {"tests": rows, "in_tokens": total, "model": cfg.vertex_model, "approx": True,
            "cost": _cost(cfg, total, 0), "currency": cfg.vertex_currency}


# Transient server/transport failures worth retrying: rate limit, backend overload, and the
# deadline/unavailable errors Vertex returns under load (e.g. 504 DEADLINE_EXCEEDED), which a
# same-sized request succeeds through on a second try.
_TRANSIENT = ("429", "500", "502", "503", "504", "deadline", "unavailable",
              "resource_exhausted", "resource exhausted", "overloaded", "internal error",
              "timed out", "timeout", "connection")


def _is_transient(exc: Exception) -> bool:
    return any(tok in str(exc).lower() for tok in _TRANSIENT)


def _generate_with_retries(client, model: str, parts, retries: int, on_retry=None):
    """Call client.generate, retrying a transient failure up to `retries` times with a short
    backoff. A non-transient error (e.g. invalid argument, auth) is raised on the first try."""
    attempts = max(1, retries + 1)
    err: Exception | None = None
    for attempt in range(attempts):
        try:
            return client.generate(model, parts)
        except Exception as e:                       # noqa: BLE001 - any SDK/transport error
            err = e
            if attempt + 1 >= attempts or not _is_transient(e):
                raise
            if on_retry:
                on_retry(attempt + 1, attempts - 1, e)
            time.sleep(min(30, 5 * (attempt + 1)))
    raise err                                         # unreachable, keeps type checkers happy


def run(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store,
        t: tmod.Target, client, actor: str, *, evidence: str = "complete", scrub: bool = False,
        limit: int | None = None, overwrite: bool = False, progress=None) -> dict:
    """Generate an answer for each wanted test and write it to _ai/answers/WSTG-XXXX-NN.json.
    A test whose answer file already exists is skipped unless `overwrite`. Each answer is
    validated (ai_review.parse) before it is written; an invalid answer is saved as
    `<test>.json.raw` and reported as an error, never overwriting a good answer.

    Returns {"results": [{test, status, in_tokens, out_tokens, message}], "in_tokens",
    "out_tokens", "cost", "currency", "written", "errors"}."""
    answers = ai_files.folder(cfg, t) / "answers"
    answers.mkdir(mode=0o700, parents=True, exist_ok=True)
    results, in_tot, out_tot = [], 0, 0
    for tid in _wanted_tests(cfg, db, cat, store, t, evidence, limit):
        res = {"test": tid, "status": "error", "in_tokens": 0, "out_tokens": 0, "message": ""}
        results.append(res)
        if progress:
            progress(tid)
        out_path = answers / f"{tid}.json"
        if out_path.exists() and not overwrite:
            res.update(status="skipped", message="answer file exists (--overwrite to redo)")
            continue
        req = build_request(cfg, db, cat, store, t, tid, scrub=scrub)

        def _note_retry(n, of, e, _tid=tid):
            if progress:
                progress(f"{_tid} retry {n}/{of} after {e.__class__.__name__}")

        try:
            text, usage = _generate_with_retries(client, cfg.vertex_model, req.parts,
                                                 cfg.vertex_retries, _note_retry)
        except Exception as e:                       # noqa: BLE001 - any SDK/transport error
            res["message"] = f"generate failed: {e}"
            continue
        res["in_tokens"] = in_t = int(usage.get("in_tokens") or 0)
        res["out_tokens"] = out_t = int(usage.get("out_tokens") or 0)
        in_tot += in_t
        out_tot += out_t
        sc = cat.scenarios[tid]
        try:
            ai_review.parse(text, test_id=tid, target_name=t.name, step_count=len(sc.steps),
                            kinds=sc.finding_kinds or tuple(cat.finding_kinds))
        except ai_review.ReviewError as e:
            ai_files._write(answers / f"{tid}.json.raw", text)
            res["message"] = f"invalid answer, saved {tid}.json.raw: {e}"
            continue
        ai_files._write(out_path, text)
        res.update(status="written", message=f"{in_t} in / {out_t} out tokens")
    written = sum(1 for r in results if r["status"] == "written")
    errors = sum(1 for r in results if r["status"] == "error")
    return {"results": results, "in_tokens": in_tot, "out_tokens": out_tot,
            "cost": _cost(cfg, in_tot, out_tot), "currency": cfg.vertex_currency,
            "written": written, "errors": errors}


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

    def generate(self, model: str, parts: list[Part]) -> tuple[str, dict]:
        types = self._genai.types
        r = self._client.models.generate_content(
            model=model, contents=self._contents(parts),
            config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0))
        usage = getattr(r, "usage_metadata", None)
        return (r.text or ""), {
            "in_tokens": getattr(usage, "prompt_token_count", 0) if usage else 0,
            "out_tokens": getattr(usage, "candidates_token_count", 0) if usage else 0,
        }
