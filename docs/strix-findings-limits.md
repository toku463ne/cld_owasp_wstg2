# Why a Strix run reports only a handful of findings

This note records what controls the number of findings an autonomous
[Strix](https://github.com/usestrix/strix) run produces, and what that means for how
this project feeds Strix through `wstg strix-brief`. It is background for operators
deciding budget and scope, not a statement about this project's own detectors.

Observations are from the Strix source at `/home/ubuntu/pentest/strix`, git `e458d8a7`
(release `v1.8.0`). File paths below are in that tree.

## Short answer

A Strix run does **not** stop because it has covered the attack surface. It stops when a
**budget or turn limit** is reached, and as it approaches that limit it is told to wind
down and **discard unfinished work**. On top of that it reports only **confirmed,
evidenced** vulnerabilities and **merges findings aggressively by root cause**, and its
breadth depends on how the root agent chooses to **fan out** — it is not an exhaustive
scanner. The result is a small set of high-confidence findings, typically single digits,
regardless of how much surface exists.

## The mechanisms, in order of impact

### 1. Termination is by budget / turns, not by coverage

Two limits end a run (`strix/interface/cli_args.py`, `strix/core/hooks.py`):

- `--max-turns` — **default 500 per agent** (`DEFAULT_MAX_TURNS` in
  `strix/config/settings.py`). Each agent is force-stopped at this limit.
- `--max-budget-usd` — **default unset (no cost cap)**. When set, the run stops cleanly on
  reaching it.

As either limit approaches, graduated **wind-down directives** are injected into every
agent at fixed bands (`strix/core/hooks.py`):

- turns: `0.70 / 0.85 / 0.95`
- root budget: `0.70 / 0.85 / 0.95`
- sub-agent budget: `0.75 / 0.80 / 0.85`, with a hard `0.90` reserve that cuts a
  sub-agent off.

The final-band directive is explicit (`_ROOT_DIRECTIVES` / `_SUBAGENT_DIRECTIVES`):

> "STOP all other work and finish immediately: secure your findings and call `{finish_tool}`
> now — **anything left unfinished when the limit is hit is discarded**."

So when a run is constrained, only the leads already driven to a confirmed result survive;
in-progress investigation is dropped. This is the main reason the count is both small and
sensitive to the budget/turn settings.

### 2. Only confirmed, evidenced findings are filed

The reporting tool (`strix/tools/reporting/tool.py`) rejects a report that lacks concrete
**evidence**, a **CVSS breakdown**, and **counterevidence / confidence-closure** metadata.
Suspicions that were not driven to a reproducible proof are not filed at all. By design the
engine prefers a few high-confidence findings over many speculative ones.

### 3. Findings are merged aggressively by root cause

An LLM dedup judge (`strix/report/dedupe.py`, `DEDUPE_SYSTEM_PROMPT`) treats a candidate as
the **same** finding as an existing one when it shares the root cause, the affected
component/endpoint, and the attack vector — i.e. **"would be fixed by the same code
change."** Many related observations therefore collapse into a single finding (for example
one "output not encoded" entry rather than one per reflecting parameter).

### 4. Breadth depends on the root agent's fan-out, not on enumeration

Sub-agents are spawned at the root agent's discretion with `create_agent`
(`strix/tools/agents_graph/tools.py`); there is no fixed pass that enumerates every
endpoint × vulnerability class. Strix pursues promising leads rather than brute-forcing the
whole surface, so inputs the root never chooses to pursue yield no finding. This is the
complement to a catalog-driven tool like this project, which mechanically enumerates every
mapped input — the two miss and catch different things.

## What this means for `wstg strix-brief`

This project's briefing is built to counter exactly the failure modes above
(`src/wstg/strixbrief.py`):

- It hands Strix the **already-mapped attack surface** (`surface.txt`) and says
  *reconnaissance is done — spend the budget on testing and PoCs, not on re-crawling*, so a
  limited budget buys exploitation rather than discovery.
- It gives a **fixed, ordered checklist** and tells the agent not to stop early, so coverage
  does not depend on what it finds first and varies less run to run.
- It lists the tests already judged **FAIL** and the project's own **confirm-first leads**
  (`SUSPECTED-*`, `CONFIRMED-*`, `REFLECTED-UNENCODED`, ...), so the agent spends its turns
  confirming known leads instead of rediscovering them.
- It summarises the **login/auth endpoints and any CAPTCHA/MFA step-up**, so authenticated
  surface (where the heavier findings live) is reachable without wasting turns.

The briefing cannot change Strix's own budget, dedup or confirmed-only behaviour; it only
makes each turn more productive.

## How to get more findings from a run

- **Do not set `--max-budget` (`--max-budget-usd`).** It is unset by default (no cap).
  Setting it does not buy more work — it only makes the graduated wrap-up/discard
  directives fire earlier, so in-progress leads are dropped sooner and the count goes
  *down*. Leave it unset and let turns bound the run. If cost must be watched, watch it
  out of band (e.g. a provider budget alert) rather than through this flag, which changes
  Strix's behaviour. With a low per-token model (e.g. DeepSeek) an uncapped run is cheap
  anyway — it is run time, not budget, that limits the finding count.
- **Raise `--max-turns`** (default 500/agent). Turns then bound the run, and the
  wind-down bands are relative, so more investigation reaches a confirmed result before
  the discard directive fires. `--max-turns 1500` is a reasonable starting point.
- **Keep `-m deep`** (the default). It is more thorough than `standard`/`quick` and, in
  practice, gives a better finding-per-cost ratio.
- **Narrow the scope** per run so the root agent fans out deeply into one area instead of
  thinly across everything. There is no scope flag for a web target (`--scope-mode` is
  for code/PR-diff targets only), so narrow it by pointing `--target` at a path
  (`-t https://host/account/`) or by splitting the work into runs — authentication,
  access control / IDOR, injection / XSS, business logic — each focused with
  `--instruction`. Load matching `--skills` (e.g. `idor,mass_assignment`) on a focused run.
- **Resume rather than restart** to add turns to a run that wound down:
  `strix -r <run name>` (the dir under `./strix_runs/`) picks up the root and every
  non-terminal sub-agent's full history and topology, so it continues the leads the
  earlier wind-down dropped instead of re-discovering them from scratch.
- Feed a rich `strix-brief` (surface + confirm-first leads + auth section) so discovery is
  already done and the turns go to exploitation. Its `README.md` prints these commands.
- Expect dedup to keep one finding per root cause: a low count is not necessarily low
  coverage. Read the run's per-item reporting ("tested-no-issue" vs "not-tested") rather
  than the finding count alone.

## Why a local / small model fits Strix poorly

Which model runs the agents also bounds the finding count, and Strix's own docs are
explicit that a local or small open-weight model fits poorly
(`/home/ubuntu/pentest/strix/docs/llm-providers/local.mdx`, same `v1.8.0` tree). This
matches the runs so far: Claude Sonnet 4.6 in `deep` produced the most findings, while the
cheaper models produced fewer — and one Gemini run filed none because the model refused the
agents outright ("blocked by the model's security locks").

- **Agentic ability is the binding constraint.** Strix leans on tool use, multi-step
  planning and self-correction over a long trajectory. The vendor warns that models under
  ~70B "struggle with these complex tasks" and recommends a frontier cloud model for any
  critical assessment, reserving local models for when privacy is the absolute priority.
- **Strix is entirely tool-driven and needs native `tool_calls`.** Every working turn must
  be a structured function call. If the inference server returns the call as plain text
  (`<tool_call>…`, `exec_command(...)`, a JSON blob in `content`) instead of a structured
  `tool_calls` field, Strix never sees an executable call, makes no progress, and gives up
  after its recovery attempts — so the run yields nothing. The vendor notes this is almost
  always an **inference-server configuration** problem, not the model or Strix: the server
  must parse the model's tool tokens into `tool_calls` (e.g. llama.cpp `--jinja` + a correct
  chat template; vLLM `--enable-auto-tool-choice` + a matching `--tool-call-parser`).
- **Context and thinking-mode pitfalls.** Strix sends a large system prompt plus many tool
  schemas, so a small context (e.g. Ollama's default `num_ctx`) truncates the tool
  definitions and the model stops emitting valid calls — set `num_ctx` to 16k–32k+. Leaving
  a reasoning model's "thinking" mode on frequently pushes the call into the text `content`;
  disable it, and use a low temperature (~0.2–0.6) for tool-call reliability.
- **Even configured correctly, small models (< ~30B) emit malformed/text-form tool calls
  far more often** than frontier models, so prefer a capable model for reliable agentic
  behaviour.

So a cheap/local model lowers cost per token but tends to lower the finding count too:
fewer leads reach a confirmed, evidenced result within the turn budget, and a mis-wired
tool-call path can zero the run. Weigh that against the `DeepSeek`-class cost figures above.

### DeepSeek specifically

The "local/small model" caution does **not** condemn DeepSeek: the cloud DeepSeek models
are explicitly **recommended** by Strix, and only an older local variant is in the
struggling-local list.

- **Recommended cloud models.** Strix lists `deepseek/deepseek-flash` (V4.1 Flash) and
  `deepseek/deepseek-v4-pro` among its recommended models for best results
  (`README.md`, `docs/llm-providers/overview.mdx`), alongside GLM-5.3, GPT-6.1, Claude and
  Gemini. These are capable cloud models, not the sub-70B local case above — which is why
  the DeepSeek runs so far produced real findings, just fewer than Claude Sonnet `deep`.
- **No cyber-access program required.** Frontier OpenAI / Anthropic / Gemini models need a
  security-testing access program (Daybreak / CVP / Fairwind) before they will run pentest
  workloads; DeepSeek (and GLM) carry no such gate. For this project, that is the practical
  reason DeepSeek via Vertex MaaS is usable off the shelf.
- **Only `DeepSeek V3.1` is in the local list** (`docs/llm-providers/local.mdx`, via
  Ollama). Running it locally re-introduces every tool-call / `num_ctx` / thinking-mode
  pitfall above; the hosted V4.x models do not have those server-config problems.
- **Caching note for cost.** DeepSeek (and GLM) cache prompts in **64-token** blocks, not
  the OpenAI 256 (`strix/config/settings.py`, `docs/advanced/configuration.mdx`). The run
  report counts a turn as a cache miss only when the cached tokens fall at least a block
  short, so the small block size makes DeepSeek caching report finer-grained — relevant when
  reading a run's token/cost breakdown rather than to the finding count.

## Caveats

- Numbers and defaults are from `v1.8.0`; later releases may differ. Re-check
  `DEFAULT_MAX_TURNS`, the warn bands in `strix/core/hooks.py`, and the dedup prompt when
  the vendored Strix version changes.
- A request a WAF/CDN blocked is never a pass — the same invariant the briefing states.
