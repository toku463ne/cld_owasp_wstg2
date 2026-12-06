# CLAUDE.md: OWASP WSTG test runner (web tool)

## Purpose

A web tool for running OWASP WSTG tests against a target.
Automate everything that can be automated. For what must stay manual, show concrete,
per-WSTG steps (exact commands or exact UI operations).

@VISION.md

`VISION.md` is the owner's requirements and the source of truth. **Do not edit it.**
When it is ambiguous or contradictory, ask the owner (or, for small things, pick the
simplest option and tell the owner what was assumed).

## Communication and language

- **Talk to the owner in Japanese.**
- Source code, comments, commit messages, documents, and all web page text are **in English**.

## Predecessor projects (read-only references)

Two earlier projects are linked into this repository as symlinks. Use them to speed up
development; do not modify them.

| Path | What to reuse |
|---|---|
| `cld_owasp_wstg/` | WSTG v4.2 index (`matrix/wstg_tests.yaml`), per-WSTG steps and pass/fail criteria (`matrix/criteria.yaml`), command lines for tools, load/rate-limit notes, CVSS 3.1 calculation (`scripts/cvss31.py`), findings model (`scripts/findings.py`), prompt for AI review, resume/skip logic of bulk runs (`scripts/run_target.py`, `scripts/run_activity.py`) |
| `mine.wstg/` | **Screenshot capture method** (`src/wstg/static/capture.js`, `src/wstg/manual.py`: paste / drop / choose files, multiple images with captions per capture), domain/site project model and evidence reuse, command catalog (`catalog/`), Kali setup script, nginx config |

Rules:
- Never read, copy, or summarize real evidence from them (`evidence/**`, `docs/owasp/evidence/**`, `*.xlsx`, any customer data).
- Adapt code to this project's design; where they conflict with `VISION.md`, `VISION.md` wins.
- Do not import from them at runtime. Copy and adapt what is needed.

## Design summary (from VISION.md)

### Targets
- Two target types: **domain** (e.g. `example.com`) and **FQDN** (e.g. `www.example.com`, a web server).
- An FQDN target normally has a parent domain target and can read the domain's evidence.
- A target selector (list) at the top left of the main page switches the whole UI; a `+` button next to it creates a target.

### Tags
- A **tag** names the condition evidence was collected under (e.g. `cf-off`, `cf-on`). Tags belong to one target and are put on evidence **versions**; one version can carry several. A tag list (with `+`) sits to the right of the target selector.
- Each target has at most one **selected tag** (stored in the database, shared by the web, the worker and the CLI). New versions get it; `latest` of every evidence folder points to the newest complete version carrying it, so everything that reads "the latest version" follows the selected tag, and evidence without such a version counts as **not collected** under that tag.
- Tags can be added to / removed from a version later (audit log keeps the history), and put on every current latest version at once.
- **Judgement state is per tag**: step verdicts, tester status overrides and reviews, evidence comments and AI reviews carry the tag id they were made under (0 = no tag) and are read and written for the selected tag. The AI files follow it too: `<target>/_ai` is a link to `<target>/_ai-tags/<tag>/` (`_none` for no tag). Tagging the current latest versions also copies this state to the tag where it has none.
- **Findings stay one per issue** and record the tags they were reproduced under (`finding_tags`): the tag selected when the finding is created, or when an imported AI review proposes it again.
- **Blocked by a WAF/CDN** (`edge.py`): when a version is stored its files are scanned for block / challenge page signatures and for the `EDGE-BLOCK:` summary line the `wstg-*` tools print when their own requests were blocked. The result is recorded with the version (`meta.json` `edge`, `evidence_versions.blocked`), apart from complete/failed.
- **Compare** (`compare.py`, Compare tab, `wstg compare`): two conditions side by side without changing the selected tag. Each condition is a (target, tag) pair - the two can be two tags of one target, or two different same-type targets (two host names for the same web server, each with its own tag or no tag), so reconnaissance already collected on a CDN-less host name is reused as it is. It shows evidence per ID (collected / failed / not collected, blocked, lines / files / the probes' result words), public addresses seen on both sides (origin exposure), test status and step verdict changes with the AI overall, recorded findings (by tag within one target, matched by kind+subject across two targets) and the CVSS of AI-proposed findings, and warnings when the targets differ, recon mode differs, or the AI model differs. Evidence a side has no version of is "not collected", never filled from the other side. A tag of '' / '-' is the no-tag state. Export as Markdown or JSON.
- **Known-attack-surface run** (`--inputs-from TAG`, or the Active-probes form): an Active-probes run under one tag reads the reconnaissance evidence (`{ev:ID}`, e.g. katana-crawl, har-browse) of another tag instead of its own - so the probes test the attack surface found before a WAF/CDN was added, against the target as it is now. The job records the tag (`jobs.inputs_from`), and so does each result's `meta.inputs_from`.
- **Run conditions per tag** (`tags.conditions`): free text the tester records - source address, proxy, WAF/CDN settings, whether the run went to the origin directly - shown on the Tags page and in the comparison header, so a difference between two tags is read with its context.
- **Origin-direct run** (`resolve.py`): a tag can carry an origin IP (`tags.origin`, authorized in the scope's `origin_ips`). While that tag is selected, the collection run connects to that IP instead of resolving the host name - to check the origin refuses connections that do not come through the WAF/CDN - with the host name and TLS SNI left as the FQDN. The runner builds a `host:port:ip` override, puts it in the job's child env as `WSTG_RESOLVE`, and the `wstg` package patches `socket.getaddrinfo` on import (only when that variable is set, so only the per-job subprocess, never the web/worker). Which IP was used is recorded on the job (`jobs.resolve`) and each version (`meta.json` "resolve"). Set with `wstg tag-origin` or on the Tags page; shown in Compare. External binaries that resolve the name themselves (curl, ffuf, nikto) need `--resolve` and are not covered by the patch.

### Pages
- **Main page** with tabs: WSTG index / Findings / Manual evidence / Automatic evidence / Tools / Scanners / Compare. Tools = helpers that move one WSTG test forward; Scanners = outside scanners (ZAP, Nuclei; Interactsh planned) run from an approved plan.
- **WSTG index**: every WSTG test with summary, link to its WSTG page, link to the official OWASP page, and status (`-`, `started`, `pass`, `fail`).
- **WSTG page**: overview, pass/fail criteria, "AI prompt" button (copies a prompt for an AI chat to judge the results), findings (create button + related findings), and steps. Each step has: summary, verdict select (`-`, `pass`, `fail`), reset button, command line or concrete operation, and evidence.
- **Findings list**: link to detail, link to source WSTG page, CVSS score, updated date.
- **Finding detail / create**: title, status (`open` / `in progress` / `closed`), created / closed dates, summary, impact, reproduction steps, CVSS rationale.
- **Manual evidence**: screenshots, uploaded files, editable text. One fixed evidence ID holds multiple items.
- **Automatic evidence**: a button to collect pre-test evidence. Modes: **full** and **light** (light skips slow or heavy tools such as nikto). An interrupted run resumes: already collected evidence is skipped.

### Evidence model
- Evidence has an **evidence ID** and can be shared by several WSTG tests. Which WSTG uses which evidence is defined per WSTG scenario (data, not ad-hoc code).
- Evidence is editable and shows its collection date. An edit creates a **new version**; the original is kept.
- Each target has a **scope record** (allowed hosts/ports, authorization reference, validity period). Every command is checked against it before running; domain targets run passive commands only,
  except evidence marked `fqdn_targets`, which contacts only the domain's registered FQDN targets, each checked against its own scope record.
- No Burp dependency: traffic-based checks use Python HTTP clients, curl, headless-browser HAR recording, and HAR import.

Implementation plan and milestones: [`docs/PLAN.md`](docs/PLAN.md).
- Prefer automation over manual evidence (e.g. extract what Burp history would show automatically when possible).
- Evidence lives **outside the repository** (path set by configuration, e.g. `/srv/wstg2/evidence`). The app refuses to start if the evidence directory resolves inside the repo.
- Folder layout, one folder per target:
  ```
  <evidence dir>/
    example.com/
    www.example.com/
  ```

### System
- Runs on **Kali Linux**. Main program is Python, managed with **uv**. Web framework: **Flask**.
- Served through **nginx on port 8083, plain HTTP** (the Python app listens on loopback only). TLS on 443 comes later, when the tool is opened to everyone.
- Users in **SQLite**, roles **admin** and **guest**.
- Access allowed only from **192.168.0.0/16** by default.

## Invariants (do not break)

- Real evidence and the SQLite database live outside the repository and are never committed.
- The repository never contains customer information: no real domains, host names, IPs, credentials. Use `example.com`, `.test`, and documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) in code, tests, and docs.
- Every write endpoint checks the role (guest is read-only) and CSRF on the server side; hiding buttons is only a convenience.
- A missing or failed collection is never a `pass`.
- Evidence blocked by a WAF/CDN is never the basis of a `pass`: a blocked request was not tested (a mitigation, not a fix). The AI answer import refuses a pass on a step whose evidence is marked blocked (browser captures excepted: the tester passes a challenge there), and the prompt tells the AI so.
- The selected tag is not switched while a collection job of the target is queued or running; one job never mixes two tags. An evidence version is never changed or removed by tagging.
- Automatic collection is resumable and idempotent: completed evidence is skipped, partial output is never treated as complete (write to a temp path, then rename).
- Heavy, noisy, or lockout-prone steps (scanners, brute force, rate-limit tests) are marked and excluded from light mode.
- Evidence that may change the target's state (`mutating: true`: write methods, uploads, account changes, destructive payloads, side-effects) is kept out of the read-only reconnaissance run and collected only with the owner's agreement (`collect --agree`, or the confirmed button). Read-only scans and active probes are reconnaissance, not mutating.
- Severity is computed from the CVSS vector; it is not stored or chosen by hand.
- A ZAP or Nuclei run starts only with an approved plan whose sha256 matches, the owner's agreement, and a scope check (the plan's scope equal to the scope record's, origin IP authorized), checked when queued and again by the worker. The scan user's credentials and session cookies never reach an argv, the YAML, a log, the database or the evidence.
- A Nuclei run never uses a public out-of-band (interactsh) server and never downloads templates: the argv forces `-ni -duc` whatever the plan says, and the plan's keys are fenced (`nuclei.ALLOWED_KEYS`).

## Safety rules for development

- During development, run commands only against a local test target started on loopback. Do not run scanners (nikto, ffuf, sqlmap, nmap, etc.) against any external host.
- Tests use temporary directories and synthetic fixtures only.
- Never commit secrets.

## How to work

- Keep steps small; write a short plan before larger changes.
- When adding a dependency, prefer the standard library or small, common packages; record the choice.
- Keep the **Commands** section below up to date as the project takes shape.
- **Update `docs/PLAN.md` whenever progress is made**: the Progress table (status, commit), what was delivered, and open items carried forward. Commit it together with the work it describes.

## Commands

Settings come from a KEY=VALUE file outside the repo named by `WSTG_CONFIG`
(example: `docs/examples/wstg2.env.example`; keys are listed in `src/wstg/config.py`).

```bash
export WSTG_CONFIG=~/.config/wstg2/wstg2.env   # optional: this file is the default

scripts/setup-kali.sh [--no-packages] [--dry-run]   # set up / update a Kali host (see README.md)

uv sync                                   # install dependencies
uv run wstg check-config                  # show settings; fails if data paths are inside the repo
uv run wstg migrate                       # create data dirs, apply migrations (backs up the DB first); moves a shared _ai folder of a tagged target to _ai-tags/
uv run wstg user-add NAME --role admin    # admin|guest; password from WSTG_NEW_USER_PASSWORD or prompt
uv run wstg user-passwd NAME
uv run wstg user-disable NAME [--enable]
uv run wstg user-list
uv run wstg serve [--dev]                 # web app on 127.0.0.1:$WSTG_APP_PORT (default 5083), behind nginx :8083
uv run wstg catalog-check [-v]            # validate catalog/ (index, evidence, scenarios); needs no config
uv run wstg evidence-classify [-v]        # split evidence into read-only recon and may-change-the-target; needs no config
uv run wstg tools-check [--strict]        # which tools of catalog/tools.yaml are installed; needs no config
uv run wstg tools-check --remote          # tools on the jump host (WSTG_DIRECT_SSH)
uv run wstg worker [--once] [--busy]      # run queued automatic evidence jobs; --busy: exit 0 if a job is running
uv run wstg collect TARGET [--mode light|full] [--evidence ID [--force]] [--agree] [--run]
                                          # bulk run is read-only recon; --agree is required to collect a mutating evidence
uv run wstg collect TARGET --stale [--from ID] [--mode light|full] [--agree] [--run]
                                          # collect again evidence whose input (e.g. har-browse) is newer than the one it read, plus its dependents
uv run wstg collect TARGET --tag NAME ... # select the tag first, then collect under it (what has no version with the tag is collected)
uv run wstg collect TARGET --mode active --inputs-from TAG --agree --run
                                          # Active probes read the recon evidence of another tag (the known-attack-surface run after a WAF/CDN is added)
uv run wstg tag-conditions TARGET NAME TEXT  # record the run conditions of a tag (source address, proxy, WAF/CDN settings, origin-direct)
uv run wstg tag-origin TARGET NAME [IP[:PORT] | --clear]
                                          # origin-direct run: the tag's collections connect to this IP (around the WAF/CDN), host name and TLS SNI unchanged; IP must be in the scope's origin IPs
uv run wstg tag-list TARGET               # tags of a target (* = selected)
uv run wstg tag-add TARGET NAME [--note TEXT] [--latest] [--select]
                                          # add a tag = the condition evidence is collected under (cf-off, cf-on); --latest labels what is already collected
uv run wstg tag-select TARGET NAME|--none # the selected tag: new versions get it, "latest" = the newest complete version carrying it (refused while a job is active)
uv run wstg tag-set TARGET NAME --evidence ID [--version N] [--remove] | --latest
                                          # put a tag on a version, take it off, or tag every current latest version
uv run wstg compare TARGET TAG1 TAG2 [--with TARGET2] [--format md|json] [--out FILE]
                                          # compare one web server under two conditions (TAG1 on TARGET = reference; a tag of '-' = no tag; --with = the other side is a second host name/target)
uv run wstg capture TARGET [--role NAME] [--url URL] [--headless] [--no-launch-chrome | --cdp URL] [--stop-file F]
                                          # record a browsing session as a HAR + DOM snapshots after JavaScript
                                          # DEFAULT: open an ordinary Chrome ourselves (NOT via Playwright, so no --enable-automation and navigator.webdriver stays false) with a debug port (--remote-debugging-port=0, port read from the profile's DevToolsActivePort) and a per-target+role persistent profile (profile_for(): <WSTG_CHROME_PROFILE or $HOME/.wstg-chrome>/<target>[-<role>], so a warm login never bleeds across targets/roles), wait until it listens, then attach -- gets past reCAPTCHA; we started it so we close it on finish. When no Chrome/Chromium is installed (WSTG_CHROME or PATH) it falls back to Playwright's built-in browser (_launch_or_fallback)
                                          # auto warm-up: a brand-new per-target+role profile fails reCAPTCHA, so when the profile is cold (no .wstg-warmed marker) the capture first opens it with NO recording (same proxy as the capture) for the tester to sign in to Google + the target and browse; pressing "Warm-up done - start recording" on the web page (or quitting that Chrome; one signed in to Google may outlive its closed window) starts the recording. One button; it only warms the first time for each role. --warm-up warms without recording; --no-warm-up skips the auto warm-up; --rewarm warms again before recording even when warmed (web: Troubleshooting > Warm up again first) - log in to the target in that window when reCAPTCHA refuses the login in the recorded (debug-port) browser, then press Warm-up done and recording starts logged in (the login request is then not in the HAR)
                                          # --no-launch-chrome: use Playwright's built-in automated browser (a clean, isolated browser; strict bot checks such as reCAPTCHA may refuse the login; no warm-up)
                                          # --cdp http://127.0.0.1:9222: attach to a Chrome the tester started themselves (left running on finish), e.g. on another host
                                          # the attach paths build the HAR from the browser's network events (Playwright's recorder cannot attach to an existing context; only the bodies the analysis reads are kept, binary bodies by size only, within a ~20 MB budget); DOM and storage state as usual
                                          # web: Tools tab > Browser capture starts it with --stop-file (Stop and save / Discard); the folded "Troubleshooting" box has "Warm up again first" (--rewarm) and "Use the built-in browser instead" (--no-launch-chrome), each with a folded "When to use it"
                                          # every ai-* command below takes --tag NAME: select that tag first (its evidence, verdicts and _ai folder)
uv run wstg ai-prompts TARGET [--test WSTG-..] [--evidence complete|any|all] [--existing skip|overwrite]
                                          # save AI prompts to <evidence>/TARGET/_ai/prompts
uv run wstg ai-anonymize TARGET [--extra TERM] [--evidence complete|any|all] [--out ZIP]
                                          # zip of anonymized prompts (target domain/hosts/IPs/org/e-mail domains replaced) + an AI instruction sheet; the real-value map stays in _ai/anon-map.json (never in the zip)
uv run wstg ai-deanonymize TARGET         # restore real values in _ai/answers/WSTG-*.json from _ai/anon-map.json, before ai-import
uv run wstg ai-run TARGET [--evidence complete|any|all] [--model ID] [--limit N] [--estimate] [--scrub] [--overwrite] [-y]
                                          # review each test through Vertex AI (Gemini): send the prompt plus the referenced evidence (capped per request), write _ai/answers/WSTG-*.json automatically (the automated counterpart of ai-bundle; no anonymization, for the org's own DPA-covered Vertex project). --estimate shows a LOCAL token/cost approximation and sends nothing (no credentials needed); default model is a low-cost tier. Needs WSTG_VERTEX_* (project/location/model, optional proxy/timeout/prices) and Google ADC
uv run wstg ai-bundle TARGET [--evidence complete|any|all] [--scrub] [--batch N] [--out ZIP]
                                          # zip of prompts PLUS the evidence folders they reference, for a file-reading AI the org has cleared for the target's data (enterprise DPA); no anonymization. The prompts in the zip list the evidence files instead of quoting them and share one findings-recorded.md (small prompts; the AI opens the files); a HAR is shipped as a slimmed copy (har.slim: requests whole, text bodies once and cut, other bodies left out). --batch N = tests the README tells the AI to do before waiting for "next" (default 5, chat AI with a sandbox; 0 = all in one run, AI agent); --scrub redacts cookie/token/e-mail values (off by default: the session/integrity tests are judged on those)
uv run wstg ai-bundle TARGET --anonymize [--extra TERM] [--evidence complete|any|all] [--out ZIP]
                                          # the same bundle with identifiers replaced in the prompts, the evidence files and the file names (target domain, brand label, org name, IPv4 (dotted and hyphenated)/IPv6, e-mail domains, _ai/anon-extra.txt terms; PEM blocks emptied, base64 values holding a real value re-encoded); binary files are left out; for an AI NOT cleared for the target's identity; map in _ai/anon-map.json, then ai-deanonymize + ai-import
uv run wstg ai-import TARGET [--overwrite] [--findings]  # import _ai/answers/WSTG-*.json
uv run wstg-replay FILE [-X M] [--path P] [-H 'N: v'] [--cookie n=v] [-p n=v] [--curl|--python|--list] [--repeat N]
                                          # replay a raw request / Burp XML export (web: Tools tab, scope-checked send)
uv run wstg zap-gen TARGET [--tag NAME] [--auth auto|session|none] [--full]     # ZAP Automation Framework plan from the evidence (template WSTG_ZAP_TEMPLATE): a proposal, printed as a diff
                                          # --auth session: ZAP gets a person's session cookie (replacer job, ${ZAP_SESSION_COOKIE}) instead of logging in; auto picks it when the captured login has a CAPTCHA or MFA
uv run wstg zap-approve TARGET ID SHA       # approve the current proposal (id + sha256 prefix from zap-gen); only an approved plan can be downloaded
uv run wstg zap-yaml TARGET [--out FILE]   # the approved plan (hash-checked); refused until one is approved
uv run wstg zap-prompts TARGET             # _ai/zap/plan-prompt.md (+ alerts-prompt.md after a report): the AI answers JSON only, never YAML
uv run wstg zap-ai-import TARGET plan|alerts FILE  # validated AI answer: plan decisions merged on the next zap-gen; alert verdicts are drafts only
uv run wstg zap-run TARGET --agree [--run] [--cookie-from-capture]  # run the approved plan in docker (WSTG_ZAP_IMAGE, pinned; WSTG_ZAP_TIMEOUT 6 h; WSTG_ZAP_MEMORY 4g) as a worker job: approved + hash + agree + scope checked when queued and again when started; credentials asked (or ZAP_USER/ZAP_PASS), handed over in a one-time 0600 file in $XDG_RUNTIME_DIR and passed as container env only; report stored in zap-report and imported
                                          # a 'session' plan: the Cookie header from ZAP_SESSION_COOKIE / a prompt, or --cookie-from-capture (the latest har-browse storage state, expired cookies left out); handed over like the credentials
uv run wstg zap-import-report TARGET FILE  # ZAP JSON report (traditional-json-plus) -> zap-report evidence, alerts linked to WSTG tests, logged-out warning
uv run wstg nuclei-gen TARGET [--severity low,medium,high,critical] [--rate 20] [--full]
                                          # Nuclei plan (a -config file, template WSTG_NUCLEI_TEMPLATE) from the scope record: http/ + ssl/ templates, third-party / lockout / fuzz / DoS tags left out, no interactsh; a proposal
uv run wstg nuclei-approve TARGET ID SHA  # approve the current Nuclei proposal
uv run wstg nuclei-run TARGET --agree [--run]  # run the approved plan in docker (WSTG_NUCLEI_IMAGE pinned; templates WSTG_NUCLEI_TEMPLATES mounted read-only; WSTG_NUCLEI_TIMEOUT 2 h; WSTG_NUCLEI_MEMORY 2g) as a worker job; results -> nuclei-report, hits linked to WSTG by catalog/nuclei/wstg.yaml
uv run wstg nuclei-import TARGET FILE     # JSONL export of a Nuclei run made by hand -> nuclei-report
uv run wstg backup [--dest DIR] [--keep 14]

uv run pytest -q                          # tests (temporary directories only); the whole suite, before a commit
uv run scripts/test-changed.py [--since REF] [--slow] [--list] [-- PYTEST ARGS]
                                          # while developing: only the tests the change can affect (own tests, importers - not through web.py/cli.py -, route tests of a changed page; core files = whole suite); `slow` tests left out unless --slow
```

Code layout: `src/wstg/` (`config.py`, `db.py` + `migrations/NNNN_*.sql`, `users.py`,
`web.py`, `web_targets.py`, `web_evidence.py` + `templates/` + `static/`, `cli.py`, `catalog.py`,
`zapgen.py` (ZAP Automation Framework plan from the evidence: scope from the scope record only, Jinja template `catalog/zap/full-auth.yaml.j2` (delimiters `<< >>`/`<% %>` so ZAP's own `{{..}}` pass through; the rendered scope is checked against the scope record), the page shows the whole plan (a diff only against the approved plan it replaces), `catalog/zap/tech.yaml` technology rules, `catalog/zap/exclude.yaml` exclusion patterns, login from the logged-in HAR with CSRF -> browser method, CAPTCHA/MFA -> session method (a person's session cookie through a replacer job); proposals per tag in `zap_configs`, diff, approval with the sha256 seen, hash-checked download) + `zap_ai.py` (JSON-only AI answers checked against what was offered; plan answer in `_ai/zap/`, alert verdicts drafts only) + `zap_report.py` (report import into the `zap-report` evidence, WSTG link from alert tags, logged-out check, person-made alert filters: rule+URL+param, broad regex refused, review date, hit count) + `zap_run.py` (the approved plan run in docker as a mode='zap' worker job: preconditions, one-time credentials file in the runtime dir, docker argv with memory limit / --add-host for origin-direct / upstream proxy, log tail, docker stop on Stop or timeout, out-of-memory kill detected (container inspected, then removed), report stored and indexed; `runner.run_job` dispatches to it, `recover` stops orphaned containers; built on `scanjob.py`) + `scanjob.py` (shared docker-job plumbing of the scanners: image check, one-time secrets file, upstream proxy, --add-host, masked live log + tail, run loop with heartbeat/stop/timeout, single-item job end) + `scanplan.py` (plans of the scanners other than ZAP in `scanner_plans`: proposal per scanner/target/tag, approval with the sha256 seen, hash-checked read) + `nuclei.py` (Nuclei plan from the scope record rendered from `catalog/nuclei/plan.yaml.j2` and fenced after rendering - allowed keys only, targets = the scope's base URL, template folders inside the read-only mount, `no-interactsh: true`; JSONL results -> `scanner_reports`/`scanner_hits`, WSTG links from `catalog/nuclei/wstg.yaml`, verdicts) + `nuclei_run.py` (the approved plan run in docker as a mode='nuclei' worker job on `scanjob.py`; argv forces `-duc -ni -nc`) + `web_nuclei.py` (Scanners > Nuclei at /t/<target>/scanners/nuclei) + `web_scanners.py` (Scanners tab: the outside scanners, latest job each) + `web_zap.py` (Scanners > ZAP at /t/<target>/scanners/zap; the old /tools/zap URLs redirect),
`targets.py` (targets, scope check, status; scope `origin_ips` for the origin-direct run), `evidence.py` (versioned store; tags new versions, moves `latest` to the selected tag), `tags.py` (tags of a target, the selected tag, tags of versions, copy of the per-tag judgement state, run conditions, the origin-direct IP), `resolve.py` (origin-direct resolve seam: parses a `host:port:ip` override and patches `socket.getaddrinfo` from `WSTG_RESOLVE`, so Python senders reach the origin IP with the host name/SNI unchanged; installed on package import only when the variable is set), `compare.py` (two tags of a target side by side: `build` -> one dict for the Compare tab, `wstg compare` and the Markdown/JSON export; `record_model` notes the `ai-run` model per answer in `_ai/answers/.models.json`), `edge.py` (WAF/CDN block detection: response check counted by `entrypoints.fetch` and `replay.send`, `EDGE-BLOCK:` summary line of the `wstg-*` tools, scan of a stored version), `runner.py`
(jobs, worker, evidence `inputs` ordering), `har.py` (`wstg-har`), `authpages.py` (`wstg-authpages`, soft-404-aware view of the auth-pages evidence for the ATHN/IDNT step greps; auto-run local tool), `dnscheck.py` (`wstg-dns`), `entrypoints.py` (`wstg-entry`), `traversal.py` (`wstg-trav`), `sessionscan.py` + `session.py`, `sesserror.py`, `sesslogout.py`, `sesstimeout.py` (`wstg-sess`), `reflect.py` (`wstg-reflect`; `confirm` subcommand = headless-browser reflected-XSS confirmation) + `xss_run.py` (background reflected-XSS confirm from the web), `cryp.py` (`wstg-cryp`, CBC padding-oracle probe and one-block decrypt) + `cryp_run.py` (start/stop padding-decrypt from the web), `timing.py` (`wstg-timing`, two subcommands for WSTG-BUSL-04: `diff` = response-timing side-channel measurement (step 1); `race` = fire N concurrent copies of a captured state-changing request and flag SUSPECTED-double-apply when more than one succeeds, a non-atomic one-time guard (step 2); mutating) + `timing_run.py` (background race probe from the web),
`limit.py` (`wstg-limit`, usage-limit probe for WSTG-BUSL-05 step 2: repeats one captured state-changing request in a row and flags SUSPECTED-no-limit when the response signature never changes, or the use where it changed; with `--reset-session` resends with the cookie removed and flags a per-session counter a fresh session resets; the concurrency bypass is the BUSL-04 Race probe; mutating) + `limit_run.py` (background usage-limit probe from the web),
`misuse.py` (`wstg-misuse`, application-misuse probe for WSTG-BUSL-07 step 1 active-defence half: bursts one captured request and reports the request where a client-observable defence appeared - 429/503, Retry-After, a 403 block, a challenge page, a dropped connection - or SUSPECTED-no-active-defence, plus an optional browser-vs-scanner User-Agent check; passive logging/alerting stays the manual monitoring-answer; mutating) + `misuse_run.py` (background misuse probe from the web),
`htmli.py` (`wstg-htmli`, HTML-injection probe for WSTG-CLNT-03 step 2-3: injects real markup - a heading, an attribute break-out, a content-spoofing link - into each GET parameter and crawled POST form field and classifies interpreted/escaped/filtered/not-reflected on the raw response; `--confirm` loads each interpreted GET case in a headless Chromium (driver injectable for tests) and checks the DOM for the injected element (step 3); reflection-check gives the char-level view; mutating) + `htmli_run.py` (background HTML-injection probe from the web),
`cssi.py` (`wstg-cssi`, CSS-injection probe for WSTG-CLNT-05 step 2: reuses htmli's GET-param + crawled-form input enumeration, sends CSS payloads - a style-attribute break-out, a style-block rule, an attribute-selector exfil rule - and classifies by WHERE the marker lands in the raw response: injected (un-encoded inside a `style="..."` attribute or `<style>` block via `style_context`), escaped (in a style context but neutralised), not-in-style (reflected outside any style context = HTML injection, CLNT-03), or not-reflected; real value exfiltration is out-of-band and stays a manual PoC; mutating) + `cssi_run.py` (background CSS-injection probe from the web),
`cres.py` (`wstg-cres`, client-side resource-manipulation probe for WSTG-CLNT-06 step 2: reuses domxss's page/target helpers to drive an attacker resource marker `https://cresmark.test/…` from the fragment and each query param in a headless browser and flag SUSPECTED-resource-manipulation when the page requests the marker host; marker host non-resolving; active probe, needs --agree) + `cres_run.py`,
`cors.py` (`wstg-cors`, CORS probe for WSTG-CLNT-07 step 2: sends safe GET requests with crafted Origins - arbitrary, null, host-substring - to every crawled endpoint and classifies the CORS headers reflects-origin+creds/null+creds/reflects-origin/wildcard/ok; non-mutating, no --agree) + `cors_run.py`,
`cloudstore.py` (`wstg-cloud`, cloud storage anonymous-access probe for WSTG-CONF-11 step 4: takes a list of storage URLs, groups them by bucket/container (S3, Azure Blob, GCS, Spaces, R2, Oracle, OSS; path and virtual-hosted styles) and, GET only, checks anonymous listing, a readable S3 ACL/policy or GCS IAM granting to everyone, a dangling bucket name (NoSuchBucket), and anonymous reads of the given objects with the signature removed; signed URLs (AWS SigV2/V4, Azure SAS, GCS, Oracle PAR) are read offline for lifetime/permissions with the signature hidden; contacts only `--allow-host` hosts, which the web takes from the cloud-storage-ownership evidence plus the scope record; `_fetch` injectable; non-mutating, the write check (step 5) stays manual) + `cloud_run.py` (background run from the web, result to cloud-storage-tests with query strings removed; `wstg-cloud find` = the passive cloud-storage-urls evidence: storage URLs in the collected pages/assets/crawl/HAR and DNS CNAMEs grouped by bucket, offered on the Tools page as tick boxes that record the owner's buckets in cloud-storage-ownership),
`ws.py` (`wstg-ws`, WebSocket handshake probe for WSTG-CLNT-10 step 2: finds ws(s):// endpoints on the base host in site-assets, drives the handshake with a forged Origin via a raw socket/TLS `_handshake` (injectable for tests) and flags insecure-transport/no-origin-check/handshake-no-auth; sends no message, non-mutating; per-message authz stays manual) + `ws_run.py`,
`clickjack.py` (`wstg-clickjack`, clickjacking confirmation for WSTG-CLNT-09 step 3: builds a cross-origin PoC that frames each crawled page in a headless browser (`_drive`, injectable) and reports FRAMED/framing-denied - catching frame-ancestors and JS frame-busting a header grep cannot - printing the PoC for each FRAMED page; non-mutating; state-changing judgement stays manual) + `clickjack_run.py`,
`pmsg.py` (`wstg-pmsg`, postMessage safety analyser for WSTG-CLNT-11 step 2: default command is static and collects the web-messaging-tests evidence from the har-browse capture (passive auto evidence after the capture; reads the HAR JS/HTML response bodies and the DOM snapshots `dom-*.jsonl`, plus any collected scripts; exit 4 when there is nothing to read), flagging message receivers with no visible `event.origin` check (window bounded by the next receiver) and senders with targetOrigin `"*"`; the `confirm` subcommand (`pmsg_confirm.py`, `_drive` injectable) frames each crawled page on a foreign opaque-null origin and posts a unique marker message in a few shapes, reporting ACCEPTED when the marker reaches a hooked DOM/eval sink (innerHTML/document.write/eval) - a receiver that acted on an attacker-origin message without checking the origin; active, needs --agree) + `pmsg_run.py` (background postMessage confirm from the web),
`xssi_confirm.py` (`wstg-xssi`, cross-site script inclusion confirmation for WSTG-CLNT-13 step 3: `_drive` injectable, loads an attacker page on a foreign (about:blank, opaque) origin that pulls each captured JS/JSON endpoint in with `<script src>`, reusing the captured session, and reports ACCEPTED when the data is read cross-origin - a JSONP callback fires (the callback param is rewritten to a known name) or the script runs and defines a new global holding data - vs executes-cross-site (ran but no read channel) or blocked (nosniff + non-script type, or a SameSite=Lax/Strict cookie so no auth rode the include); the browser attaches the auth cookie only when SameSite=None, confirming SameSite end to end; candidates come from `har.xssi_endpoints` (shared with `wstg-har xssi`); active, needs --agree) + `xssi_run.py` (background XSSI confirm from the web; the static view is the xssi-tests evidence, now an `after_capture` passive auto evidence `wstg-har xssi {ev:har-browse}`),
`flash.py` (`wstg-flash`, Flash/SWF cross-site-flashing finder for WSTG-CLNT-08 step 2: static, local-files-only (whitelisted in analysis.LOCAL_TOOLS), collects the flash-tests evidence from the har-browse capture (passive auto evidence after the capture; exit 4 when there is nothing to read), finds SWF assets in the capture's DOM snapshots (`dom-*.jsonl`) and any collected markup/scripts (`*.swf`, `<param name="movie">`, `<object>`/`<embed>`, `swfobject.embedSWF`) and in the HAR (requests to `.swf`, responses with Content-Type application/x-shockwave-flash via `har._load`), and flags the unsafe embed settings allowScriptAccess=always / allowDomain=* / allowNetworking=all; FlashVars keys only, values hidden; decompiling the SWF stays manual), `arjunrun.py` (`wstg-arjun`, hidden-parameter discovery for the hidden-params evidence: Active probes tier, heavy; picks up to 25 GET endpoints of the base host from katana-crawl + har-browse, runs Arjun (GET, rate limit, no redirects, never --passive), writes hidden-params.json with known/hidden names per endpoint; refused on an origin-direct tag since Arjun resolves the name itself; `inject.gather(..., arjun)` adds the hidden parameters to the candidates of wstg-inject / wstg-ssrf / wstg-redir / wstg-errh, which take `--arjun DIR` in their catalog argv and from the Tools tab), `ffufcheck.py` (`wstg-ffuf`, ffuf JSON judge), `ffufrun.py` (`wstg-ffuf-run`, ffuf in resumable word-list chunks), `replay.py` (`wstg-replay`, Burp request replay), `forge.py` (`wstg-forge`, parameter forging) + `forge_run.py` (background batch forge from the web), `inject.py` (`wstg-inject`, injection probe engine: payload packs + error/boolean/eval/time classifiers for the WSTG-INPV active-probe steps) + `inject_run.py` (background per-pack probe from the web), `xxe.py` (`wstg-xxe`, XML injection / XXE probe: structure-break and in-band external-entity detection for WSTG-INPV-07 step 2; gathers XML entry points generically from katana-crawl + har-browse - XML bodies, inline-XML params, and XML-reference params; OOB and uploads stay manual) + `xxe_run.py` (background XXE probe from the web), `rawreq.py` (`wstg-raw`, raw/malformed request probe for WSTG-INPV-16 step 2: path-normalisation front-end bypass and a raw-socket parser battery; the judge decides against the owner's front-end config) + `rawreq_run.py` (background raw request probe from the web), `hostinj.py` (`wstg-host`, Host header injection probe for WSTG-INPV-17 step 2: a forged host marker across paths and proxy headers, reflection into redirects/headers/body plus an opt-in cache-poisoning check on a unique cache-buster URL; the reset-email link stays manual) + `hostinj_run.py` (background Host header probe from the web), `ssrf.py` (`wstg-ssrf`, SSRF probe for WSTG-INPV-19 step 2: reuses the inject engine's parameter discovery, keeps the URL/host-taking inputs, replaces the value with internal/metadata/loopback/notation/`file://` targets and detects fetched-content signatures in-band; opt-in out-of-band token payloads and read-only gopher/dict schemes; the blind case stays manual) + `ssrf_run.py` (background SSRF probe from the web), `errh.py` (`wstg-errh`, error-triggering probe for WSTG-ERRH-01 step 2: resends each discovered request with a quote/oversized/non-numeric value, broken JSON, and a non-existent path, then scans responses for disclosure markers - stack traces, SQL errors, internal paths, framework debug pages; repeats each request's own method only) + `errh_run.py` (background error-handling probe from the web), `openredir.py` (`wstg-redir`, open-redirect probe for WSTG-CLNT-04 step 2: puts an external non-resolving marker into redirect-controlling inputs with bypass shapes and detects it in a Location header, meta refresh, or JS navigation sink without following redirects) + `openredir_run.py` (background open-redirect probe from the web), `domxss.py` (`wstg-domxss`, DOM-XSS probe for WSTG-CLNT-01/02 step 2: drives a marker payload from the URL fragment and query params into a sink in a headless Chromium via Playwright, reusing the captured session, and detects execution through a window flag or a hooked alert; driver injectable for tests) + `domxss_run.py` (background DOM-XSS probe from the web), `busl.py` (`wstg-busl`, server-side validation / boundary probe for WSTG-BUSL-01 step 2: parses crawled HTML forms for client constraints - number min/max, maxlength, required, typed inputs - submits each form valid then with one field violating its constraint, and flags SUSPECTED-accepted when the server answers a violation like the valid baseline; mutating) + `busl_run.py` (background validation probe from the web),
`busl3.py` (`wstg-busl3`, integrity-check tampering probe for WSTG-BUSL-03 step 2: finds signed tokens - JWTs and opaque `body.signature` values - in a captured request's Authorization header, cookies, or params, and resends with the signature stripped/flipped/set to alg=none or the payload changed under the original signature, flagging SUSPECTED-accepted when the server answers like the untampered baseline; forging plain values stays with wstg-forge; mutating) + `busl3_run.py` (background integrity probe from the web; server-side log collection guidance with nginx/IIS samples lives in the `integrity-server-logs` evidence) + `web_tools.py` (Tools tab), `provenance.py` (evidence versions a Tools-tab probe read, recorded in its state and on the added item; stale display), `capture_run.py` (start/stop `wstg capture` from the web; passes `--cdp` through for the attach-to-your-own-Chrome path), `analysis.py` (auto-run step commands), `prompt.py` + `ai_review.py` + `ai_files.py` + `anonymize.py` (anonymize AI prompts - target domain/hosts/IPs/org name/e-mail domains + the evidence-root path replaced with placeholders - into a zip for a cloud AI, keeping the real-value map in `_ai/anon-map.json`, and de-anonymize the answers before import; `ai_files.agent_bundle_zip`/`write_bundle` is the other path: raw prompts + the evidence folders they reference, no anonymization, for a file-reading AI the org has cleared for the data, with an opt-in `anonymize.scrub_secrets` credential redaction; `bundle_run.py` builds that bundle in the background (started from the WSTG index, `wstg ai-bundle` as a detached process, state in `_ai/.bundle/`, zip downloaded when ready); `ai_vertex.py` (`wstg ai-run`) is the automated path: it calls the Vertex AI Gemini API once per test (prompt + the full referenced evidence as request parts, no anonymization, for the org's own DPA-covered project), validates each answer and writes `_ai/answers/WSTG-*.json`; `plan_cache` groups the tests by the big evidence they share and `run` uploads that evidence once per group as a Vertex context cache (cached-input price, deleted when the group is done, inline fallback on any cache failure; `WSTG_VERTEX_CACHE=off` disables it); `estimate()` counts input tokens (and cost when prices are configured, with and without the cache) without sending; the Gemini client is an injected seam (`VertexClient` wraps `google-genai`, imported lazily), so tests use a fake)
(AI prompt, answer import, prompt/answer files)), catalog data in `catalog/`
(`wstg_index.yaml`, `evidence/*.yaml`, `wstg/WSTG-*.yaml`, `tools.yaml`; schema in `catalog/evidence/core.yaml`
and `src/wstg/catalog.py`), tests in `tests/`, setup in
`scripts/setup-kali.sh` + `deploy/nginx/wstg2.conf.template`.
Schema changes: add a new numbered migration; never edit an applied one.
