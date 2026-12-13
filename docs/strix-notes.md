# Strix operational notes (investigation memos)

Background notes from reading the Strix source at `/home/ubuntu/pentest/strix`,
git `e458d8a7` (release v1.8.0). These are observations about Strix the external
tool, not about this project's own code. See also
[`strix-findings-limits.md`](strix-findings-limits.md).

## Pentest coverage: tracked, but there is no coverage *percentage* (2026-12-14)

Question: can Strix's **pentest** coverage (what attack surface was tested) be
confirmed after a run? Yes — Strix has a dedicated coverage ledger — but it is
qualitative; there is **no numeric coverage rate (%)**, because there is no
denominator (no total attack-surface count).

Mechanism (`strix/tools/coverage/tools.py`):

- Agent tools `record_coverage(surface, risk_area, outcome, evidence)`,
  `update_coverage`, `list_coverage`. Each agent records *what* it reviewed,
  *for which risk*, and *how it closed*.
- `outcome` is one of five (`VALID_OUTCOMES`): `reported`, `no_issue_found`,
  `ruled_out` (must name the control), `not_applicable`, `needs_follow_up`
  (plausible but unresolved — used instead of silently dropping a candidate).
- Duplicate surface×risk rows are rejected (→ `update_coverage`); the root agent
  reconciles `needs_follow_up` rows at the end (system prompt enforces this,
  `tests/test_coverage_reconciliation_prompt.py`).

Confirming it after a run:

- Client-facing artifact `<run_dir>/coverage.json` (`strix/report/coverage.py`).
  It separates `agent_reported` (self-report) from `machine_observed` (which
  agents ran, which skills they carried, how the run terminated) by `source`, so
  a hallucinated "tested and clean" is distinguishable from a runtime fact.
- **gaps**: a risk class assigned to an agent (as a skill) with no coverage entry
  is published as "unexamined" (`skill_coverage_gaps`,
  `tests/test_finish_coverage_gate.py`).
- **complete flag**: `false` when the run was cut short by budget/turns.
- `finish_scan` returns a coverage summary (counts per outcome, unresolved,
  gaps) and confronts the root agent with it (`strix/tools/finish/tool.py`).
- Coverage also appears in the SARIF report (`strix/report/sarif.py`,
  `_build_coverage_rule`/`_build_coverage_result`) and in the TUI/viewer
  (`CoverageRenderer.tsx`, `render/coverage.go`).

Limits:

1. No coverage %; it is a ledger of surfaces × risks + outcome counts + gaps.
2. Entries are largely self-reported (`agent_reported`); the design flags the
   hallucinated-"clean" risk but cannot prove a claim true.
3. On budget/turn cut-off, unfinished work is discarded, `complete: false`, and
   the rest stays as `needs_follow_up` / gaps.

(Aside: Strix has **no code-coverage** tooling for its own test suite — no
`pytest-cov`, no `[tool.coverage]`, CI runs `pytest -q` only; ~2,833 tests
collected. Unrelated to pentest coverage.)

## Vertex "safety-off" budget proxy: helps refusals, hurts findings (2026-12-14)

The owner asked whether running a local OpenAI-compatible proxy
(`~/vertex_off_proxy.py`) would improve a Strix run. The proxy points
`STRIX_LLM`/`LLM_API_KEY` at `127.0.0.1:8400`, rewrites each request to
`vertex_ai/gemini-3.8-flash`, turns all `HARM_CATEGORY_*` safety settings OFF,
tracks token cost (cache-aware) to `~/current_run_cost.json`, and returns HTTP
**429 the moment cumulative cost reaches a budget** (default $5).

Where it helps:

- **Disabling Gemini safety filters is the real win** for pentesting: Gemini
  otherwise refuses/truncates injection and exploit content, which breaks a run.
- Accurate cost visibility (`/run-cost`), correct cached-token pricing.

Where it hurts our goal (more findings / coverage):

- The 429 budget cap is **worse than Strix's own `--max-budget`**. Strix's
  `--max-budget` injects graduated wind-down directives (0.70/0.85/0.95: "secure
  findings, call finish") before stopping; the proxy's blunt 429 gives **no
  wind-down**, so in-progress/unsaved work is more likely lost. Strix handles a
  persistent 429 by retrying then stopping gracefully (root→'stopped',
  `tests/test_runner_rate_limit.py`) — but without the "secure findings now"
  grace, and after wasting retries treating the permanent 429 as transient.
- This contradicts the findings-limits guidance (do not cap budget; bound the
  run with `--max-turns`).
- `gemini-3.8-flash` is a cheap flash tier; small/cheap models suit Strix poorly
  (confirming exploits), trading cost against findings quality.
- Unrelated to request pacing / fail2ban.

Recommendation:

- Use the proxy for **safety-OFF + cost visibility**, but set `max_budget_usd`
  high enough that the 429 never fires (bound the run with Strix `--max-turns`).
- If a hard cost ceiling is required, prefer Strix's own `--max-budget`
  (graceful wind-down) over the proxy's 429.

Operational cautions: the proxy hard-codes `vertex_project = oam-ai-508005` —
confirm it is the org's DPA-covered project; with safety OFF the target's data +
attack strings go to Vertex, so confirm that is within authorization. A stream
that errors mid-way leaves that call's cost unrecorded (minor).
