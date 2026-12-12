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

## Caveats

- Numbers and defaults are from `v1.8.0`; later releases may differ. Re-check
  `DEFAULT_MAX_TURNS`, the warn bands in `strix/core/hooks.py`, and the dedup prompt when
  the vendored Strix version changes.
- A request a WAF/CDN blocked is never a pass — the same invariant the briefing states.
