# Implementation plan

Requirements: [`VISION.md`](../VISION.md). Working rules: [`CLAUDE.md`](../CLAUDE.md).

## Progress

Last updated: 2026-12-07

| # | Milestone | Status | Notes |
|---|---|---|---|
| M0 | Skeleton | **Done** (`5d9c082`) | 23 tests pass; CLI and waitress server checked by hand |
| M1 | Catalog | **Done** | All 94 WSTG v4.2 scenarios (97 tests, 3 merged); schema and validator; 121 evidence; catalog-check clean |
| M2 | Targets and main page | **Done** | Targets, scope records and check, selector, tabs, WSTG index |
| M3 | WSTG page | **Done** | Overview, criteria, steps, verdict/reset, commands, evidence (view, edit, collected date), findings, AI prompt |
| M4 | Manual evidence | **Done** (browser paste to be checked on Kali) | Versioned store, capture box, upload, text, edit/remove as new versions |
| M5 | Automatic evidence | **Done** (real tools to be checked on Kali) | Jobs, worker, light/full, resume, scope check, cancel, proxy |
| M6 | Findings | **Done** | List, create from WSTG page, detail/edit, status and dates, CVSS 3.1 |
| M7 | AI prompt | **Done** | Criteria, verdicts, commands, evidence excerpts, findings |
| M8 | Deployment | **Done** (checked on Kali) | `scripts/setup-kali.sh`, nginx :8083, user services, backup, test tools from `catalog/tools.yaml` |
| M9 | More automation | **In progress** (part 1 HAR analysis, part 2 HAR capture) | `src/wstg/har.py` (`wstg-har`), `src/wstg/capture.py` (`wstg capture`), wired into SESS-02/04/05, ATHN-01, CRYP-03 |
| T1 | Tags | **Done** | Tags on evidence versions, selected tag per target, `latest` follows it, per-tag skip, web + CLI |
| T2 | Verdicts and AI reviews per tag; "blocked" result | **Done** | Per-tag judgement state and `_ai` folder, finding tags, `edge.py` block detection, pass refused on blocked evidence |
| T3 | Compare tab | **Done** | `compare.py`, Compare tab, `wstg compare`, Markdown / JSON export |
| T3b | Compare across two host names | **Done** | two different same-type targets as the two sides (reuse a CDN-less host's evidence); findings matched by kind+subject |
| T4 | Probes reading another tag's recon; run conditions | **Done** | `--inputs-from TAG`, `tags.conditions` |
| T4b | Origin-direct run (around the WAF/CDN) | **Done** | `resolve.py` seam (`WSTG_RESOLVE`), `tags.origin` + scope `origin_ips`, `wstg tag-origin`, shown on the Tags page and in Compare |
| Z1 | ZAP alongside the tool: plan from evidence, approval, report import | **Done** (stages a-c) | `zapgen.py`, `zap_ai.py`, `zap_report.py`, Tools > ZAP plan, `wstg zap-*`, migration 0022 |
| Z2 | ZAP run from the tool (docker, worker job) | **Done** (to be checked on Kali with the real image) | `zap_run.py`, `wstg zap-run`, Run section, migration 0023, setup pulls the image |
| S1 | Scanners tab: ZAP moved out of Tools, shared scanner parts | **Done** | `web_scanners.py`, `scanjob.py`, `/t/<target>/scanners/zap` |
| S2 | Nuclei: plan -> approval -> run, results linked to WSTG | **Done** (to be checked on Kali with the real image) | `nuclei.py`, `nuclei_run.py`, `scanplan.py`, `web_nuclei.py`, migration 0024 |
| S3 | Arjun: hidden-parameter discovery as automatic evidence | **Done** (to be checked on Kali with the real arjun) | `arjunrun.py` (`wstg-arjun`), evidence `hidden-params`, probes take `--arjun` |
| S4 | Interactsh (plan A, HTTP only) on the Kali host | **Next** (waits for the owner's proxy/DNS/cert) | |

### Strix briefing: request-pacing section to avoid fail2ban / lockout (owner request, 2026-12-14): delivered

The owner needs the Strix briefing to make requests slow enough not to be banned by
fail2ban. Strix (v1.8.0, `/home/ubuntu/pentest/strix`) has no request-rate flag and sends
requests through its own tools, so the only lever is the instruction text. Added
`_pacing_section(tag)` to `strix-brief` (`src/wstg/strixbrief.py`), wired into the briefing
body and reinforced with one line in `_rules_section`, as a new `## Request pacing` section
in `instruction.md` (the `--instruction-file`; not in `surface.txt`). It states:

- fail2ban is **not only a login control**: a burst of 4xx/404s, server errors, or
  WAF-matched requests to **any** endpoint trips it. Fuzzing / forced-browsing / injection
  sweeps (which generate many 4xx fast) are called out to throttle hardest.
- a ban is **IP-wide and long (on the order of a day)**, so a single ban ends testing from
  that source for the rest of the engagement window — avoiding a ban matters more than speed.
- pace every request (sequential over parallel bursts, low sustained rate, spread repeats);
  on 403/429/reset/timeout/Retry-After appearing mid-run, assume a ban, **stop and do not
  retry** (retries extend the ban), and report that testing was halted.
- a blocked / rate-limited request is never a pass and never a finding (existing invariant).
- if the tester recorded a rate/threshold in the tag's run conditions, stay within it.

Advisory to Strix, not a safety control (Strix runs its own attacks outside this project's
gates). Test in `tests/test_strixbrief.py` asserts the section and its fail2ban/back-off text.

### Strix briefing: authentication section and confirm-first probe leads (owner request, 2026-12-12): delivered

To make the Strix brief sufficient for a cheaper model (DeepSeek V4), two sections were
added to `strix-brief` (`src/wstg/strixbrief.py`), both staying within the briefing's
privacy model (parameter names and generic verdict words only - no credentials, cookies,
tokens or captured response bodies):

- **`_auth_section`**: lists the login/auth endpoints the recon mapped (method, path,
  parameter names only, filtered by `ep.LOGIN_URL_RE`, logout excluded) and any CAPTCHA/MFA
  step-up indicators seen (generic words matched in parameter names and the `auth-pages`
  evidence). A weaker model can then authenticate without the brief ever carrying a secret.

- **`_leads_section` / `_lead_lines`**: scans every collected probe's stdout (selected tag)
  for this project's distinctive verdict tokens (`SUSPECTED-*`, `CONFIRMED-*`,
  `REFLECTED-UNENCODED`, `NEW SIGNATURE`, `TRUSTS a client source-IP`, CORS classes, `FRAMED`,
  `ACCEPTED`, ...) and lists them as "confirm-first" leads, so the model verifies what our
  probes already flagged before exploring new surface. Each line is trimmed at the first `(`
  so a probe's response-body excerpt never leaves with the briefing; capped at MAX_LEADS.

Tests in `tests/test_strixbrief.py` (login endpoints + reCAPTCHA surfaced without values;
leads surfaced with the body excerpt dropped). Refinement: the auth section uses a
dedicated `_LOGIN_PATH_RE` so "auth" does not match "Authorized" in an unrelated path,
leads are trimmed at a word boundary, a probe's own `#` comment lines are not surfaced, and
a lead that is only a prefix of a longer lead from the same probe is dropped.

Also documented why an autonomous Strix run reports only a handful of findings (budget/turn
wind-down with discard, confirmed-only reporting, root-cause dedup, lead-driven fan-out) and
how the briefing mitigates it: [`docs/strix-findings-limits.md`](strix-findings-limits.md).

### WSTG-INPV-05: inject recognises .NET System.Data filter-expression errors (owner request, 2026-12-12): delivered

Cross-checking a Strix run surfaced a HIGH filter-expression injection (a caller value
concatenated into a `DataTable.Select()` / `DataView.RowFilter` expression, so a single
quote raises a `System.Data.ExpressionParser` error and an injected column name dumps the
table). `wstg-inject`'s error channel missed it: `_SQL_ERRORS` had no .NET in-memory
expression-parser signatures, so the distinctive `The expression contains an invalid string
constant` / `Cannot find column [...]` / `does not belong to table` / `Syntax error in the
expression` family read as plain content. Added `_DOTNET_EXPR_ERRORS` and appended it to
`_SQL_ERRORS` (used by the `sqli` pack, whose quote payloads already trigger the error);
`src/wstg/inject.py`, test in `tests/test_inject.py`. The `errh` stack-trace disclosure
markers already caught the exception body separately; this makes `inject` classify the
parameter as an injection point (INPV-05). Detection still depends on the endpoint being
in the probe's candidate set (the rate-lookup POST was captured in katana-crawl/har-browse
on the target, so a re-collected inject run should now flag it).

Also confirmed, no code needed: the J-Talk reflected-XSS finding (userID reflected unescaped
into an inline script on a POST login endpoint) is now covered by the INPV-01 POST-parameter
change above - the endpoint also reflects on GET, and reflect's candidate filters
(STATE_PATH_RE, LOGOUT_PATH_RE) do not skip `login` paths, so a re-collected reflection-check
probes `userID` via GET and flags it.

### WSTG-INPV-01 / INPV-17: reflect probes POST-discovered parameters, and a client-IP trust probe (owner request, 2026-12-12): delivered

Two more gaps found by cross-checking a Strix run.

1. **Reflected parameter seen only in a POST body (WSTG-INPV-01).** `loginHashCode`, reflected
   unescaped into an inline script on `Manager.aspx`, was missed: `wstg-reflect` built its
   candidates only from crawl GET URLs, and that parameter appears only in POST bodies in the
   capture. The same value reflects identically whether it arrives by GET or POST, so
   `reflect.candidates()` now also harvests parameter names from POST form/JSON bodies in the
   HAR (`_post_pairs`) and probes them with a **read-only GET** (never replaying the
   state-changing POST). `src/wstg/reflect.py`; tests in `tests/test_reflect.py` (a POST-body
   `loginHashCode` is probed via GET and flagged REFLECTED-UNENCODED in a script string).

2. **Client-supplied source-IP header trusted (WSTG-INPV-17).** The app echoed
   `X-Forwarded-For` into its WebInfo `IP` field and the login `ip` argument; no probe tested
   it (`wstg-host` covers Host-family headers only). New tool `src/wstg/xff.py` (`wstg-xff`)
   sends a unique documentation-range marker (203.0.113.0/24) in `X-Forwarded-For`,
   `X-Real-IP` and the RFC 7239 `Forwarded` header, one at a time, across the crawl/capture
   URLs (IP-hinting endpoints first) and reports any endpoint that echoes the marker while the
   unforged baseline did not. GET only, no cookies, marker IPs never real, marker value never
   printed. Evidence `client-ip-trust` (auto, light) wired into WSTG-INPV-17 as an auto-run
   step and the AI judge, reported as a `forgeable-request` finding; tests in `tests/test_xff.py`.

### WSTG-SESS-06: logout check replays each authenticated view, not one per path (owner request, 2026-12-12): delivered

False negative found by cross-checking a Strix run: the tool judged "logout invalidates the
session" while the session in fact persisted (Strix replayed the old cookie against
`/WEB/WIMS/Manager.aspx?action=ReturnCustomerInfo&xslFile=...` and got the account's SPC
number). Root cause: `sesslogout.candidates()` deduplicated the pages-to-replay by path
template (`harmod._template`), so on a single-endpoint app where one `Manager.aspx` serves
every authenticated screen via `action=`/`xslFile=`, all views collapsed to one candidate -
and the representative kept (latest-first) was the client-rendered menu shell, identical with
and without the cookie, judged "public page". The one authenticated data view that still
answered with the old cookie was never replayed.

- `src/wstg/sesslogout.py`: new `_route_key()` keys a candidate by the path template plus the
  routing parameters' values (`action`, `xslFile`, `op`, `cmd`, `do`, `view`, `page`, ...),
  falling back to the set of query parameter names, so each authenticated view of one endpoint
  is a distinct candidate. `candidates()` now puts routing-parameter views (the data screens)
  ahead of bare pages and raises `MAX_CANDIDATES` 3 -> 8, so the cap keeps the views most
  likely to reveal a persisting session; the replay label shows the routing parameter names
  (values never printed). GET-only, cookie values still masked.
- Tests: `tests/test_sesslogout.py` - a single-endpoint HAR whose `?action=...` data view is
  loaded before the bare shell; the fix replays the data view and reports "still accepted
  [FAIL]" where a path-only dedup had reported "invalidates" (15 pass).

### WSTG-CONF-02 / SESS-02: internal-address exposure and session-cookie attribute coverage (owner request, 2026-12-12): delivered

Two gaps found by cross-checking a Strix pentest run against the tool's own evidence. Both
were cases where the raw data was collected but no check surfaced it as a finding.

1. **Internal-address exposure (WSTG-CONF-02).** A real finding (a 302 whose `Location` was
   `http://192.168.2.16/cyber/spc/asp/deny.asp`, an internal RFC1918 host forwarded to the
   client by a reverse proxy that did not rewrite it) sat in `katana-crawl` but was never
   reported: `wstg compare`'s origin-exposure lists only globally-routable IPs. New local,
   files-only tool `src/wstg/expose.py` (`wstg-expose`, in `analysis.LOCAL_TOOLS`) reads the
   crawl and the browsing HAR and lists private/loopback/link-local/CGNAT/IPv6-ULA addresses
   in discovered URLs, redirect `Location` headers, response headers and bodies, calling out
   a plain-HTTP internal redirect (leaks the host and shows the hop runs without TLS).
   Documentation ranges are excluded so the project's own example data never trips it.
   Evidence `internal-address-exposure` (auto, light, reads katana-crawl + har-browse), wired
   into WSTG-CONF-02 as an auto-run step plus the AI judge (`infrastructure-information-leak`).

2. **Session-cookie attributes across paths (WSTG-SESS-02).** A Classic ASP `ASPSESSIONID...`
   set by `/cyber/` without Secure/HttpOnly was caught only by nikto (full mode, prose), not
   judged: `session-token-samples` hits the top page only and the HAR holds just the walked
   pages. New GET-only recon tool `src/wstg/cookiescan.py` (`wstg-cookies`) requests the
   distinct same-host paths the crawl/capture found (root + .asp/.aspx/login/account first,
   capped at 25) WITHOUT cookies and judges each session cookie's Set-Cookie with the same
   rules as `wstg-har cookies` (reuses `har._is_session_cookie`/`_cookie_weaknesses`). Values
   are never printed. Evidence `cookie-flag-scan` (auto, light), wired into WSTG-SESS-02 as an
   auto-run step and the AI judge.

- Tests: `tests/test_expose_cookies.py` (19) - the internal_kind classifier, expose finding
  internal IPs in katana / plain-HTTP redirect / headers / body and passing clean, nothing-to-read
  exit 4; cookie Set-Cookie parse, path prioritisation, the Classic ASP cookie flagged WEAK while
  a tight ASP.NET cookie is OK, and no-cookie handling. `wstg catalog-check` and
  `wstg evidence-classify` (both read-only recon) clean.

### WSTG-INFO-05: catch hardcoded keys under vendor names and merchant ids (owner request, 2026-12-09): delivered

A real finding (a Paygent `token_gen_key = 'test_test'` and `merchant_ID = '50630'` hardcoded in client-side JS on an authenticated page) would have been missed: the page IS in scope (INFO-05 step 9 `wstg-har source` scans the logged-in capture bodies and the DOM after JavaScript), but the secret detection was too narrow.

- `har.py` `_SECRET_RES` `assigned-secret`: the name is no longer only the fixed `api_key/secret/access_token/...` set - it now also matches any identifier ending in `key`/`token`/`secret` with a separator (so `token_gen_key`, `x_api_token`, `data-secret` are caught, while bare words like `monkey`/`turnkey` are not) and a `merchant_id`. The minimum value length dropped from 6 to 4 so a short numeric merchant id still registers. Values are still masked, so the output keeps going to the INFO-05 AI review, which sorts a real secret from a public identifier or a test placeholder (gitleaks in steps 2/4/6 suppresses a low-entropy value like `test_test`; this regex-based scan does not, so it is the effective lever on authenticated JS).
- `catalog/wstg/WSTG-INFO-05.yaml`: a note on what step 9 now flags and how to judge it.
- Tests: `tests/test_har_source.py` - the vendor key name and merchant id surfaced (masked, values never printed in full), an ordinary variable not flagged, and a pattern-scope unit test (separator required, so `monkey`/`turnkey` are not hits).

### WSTG-ATHZ-01: POST-body traversal, path disclosure, file-existence oracle (owner request, 2026-12-09): delivered

Closing gaps the tool had against a real finding (an `xmlPreview` POST parameter doing path traversal, path disclosure and a 504-based file-existence oracle / DoS on an ASP.NET/XSLT endpoint):

- `traversal.py`: `FILE_PARAM_RE` now also matches names CONTAINING a strong file token (xml, preview, template, filename, filepath), so a vendor parameter like `xmlPreview` is caught, not only the fixed `file/path/...` set.
- `traversal.py`: new `web.config` signature (`<connectionStrings>`/`<system.webServer>`/`<machineKey>`/`<appSettings>`) alongside /etc/passwd, win.ini and base64 source.
- `traversal.py`: PATH DISCLOSURE flag - every payload response is scanned for an absolute filesystem path the baseline did not have (`WIN_PATH_RE` matches any drive + directory chain, e.g. `D:\Applications\WIMS\XmlFiles\...`; `UNIX_PATH_RE` for common roots).
- `traversal.py`: SUSPECTED file-existence oracle / DoS flag - a payload that makes the server 5xx or hang (timeout / reset) while the baseline answered (`_is_error_or_hang`).
- `traversal.py`: non-GET request bodies are probed. `collect_post_candidates` reads the HAR via `forge.gather_requests`; each non-GET request with a file-naming body or query parameter becomes a `Candidate` that carries the captured `forge.Req`; `_send_req` rebuilds and re-sends it with the one parameter set to each payload verbatim (payload encoding preserved, other fields kept real). Gated behind `--agree`, because re-sending a POST/PUT/PATCH/DELETE repeats a state change: the read-only recon run stays GET-only.
- `errh.py`: the `windows-path` disclosure marker now matches any drive + directory chain (was only `inetpub|wwwroot|Windows|Users|xampp|laragon`), so `D:\Applications\...` is recognised.
- Catalog: recon `traversal-probe` description updated (web.config, PATH DISCLOSURE, existence-oracle flags); new active, mutating evidence `traversal-post-probe` (wstg-trav `--agree`); WSTG-ATHZ-01 gains an active step collecting it and the judge step reads both and reports path disclosure and the oracle / DoS separately.
- Tests: `tests/test_traversal.py` - POST `xmlPreview` body probed with `--agree` (path disclosure + 504 oracle flags, request actually sent), not probed without `--agree` (GET-only note), web.config signature and `xmlPreview` name. `catalog-check` clean (97 tests, 94 scenarios).
- Not a DoS trigger: the tool detects the oracle / thread-exhaustion signature from a single payload differing from the baseline; it does not flood the target (that stays out of scope by the CLAUDE.md invariant).

### Scanners tab: Nuclei, Arjun, Interactsh (owner request, 2026-12-06): planned
The owner wants Nuclei, Arjun and Interactsh run and collected by the tool. The Tools tab
stays for the tools that move a WSTG test forward; outside scanners get their own tab.

Decisions (owner, 2026-12-06):
1. A new main-page tab **Scanners**: WSTG index / Findings / Manual evidence / Automatic
   evidence / Tools / **Scanners** / Compare.
2. **ZAP moves** from Tools to Scanners (URLs, links on the WSTG index/page, CLAUDE.md).
3. **Arjun** is not a Scanners page: it is automatic evidence (Active probes tier, heavy, out
   of light mode) whose parameter list the existing probes read through `{ev:ID}` (inject,
   ssrf, forge, ...), so it feeds the WSTG flow.
4. **Interactsh** server is self-hosted, never a public server (oast.fun etc.). The owner
   chose to put `interactsh-server` on the Kali host, reached through the organisation's
   reverse proxy (openresty). **Plan A first: HTTP/HTTPS interactions only** - a wildcard A
   record `*.<oob domain>` at the usual DNS provider points at the proxy, the proxy
   terminates TLS with a wildcard certificate and forwards those host names (Host header
   kept) to the server's HTTP port on Kali; DNS interactions are not seen (the provider
   answers them). Plan B (NS delegation + DNS forwarded too) is out for now: it has open
   issues on the owner's side. Expose nothing but the interactsh HTTP port to the proxy; the
   web app (8083) and SSH stay unreachable from it. Server URL and token in the config
   (token in a file outside the repo, never in argv/logs/evidence).
5. **Nuclei** follows the ZAP pattern: plan (template tags, severities, rate limit, targets
   from the scope record only) -> diff/approval with sha256 -> agreement -> scope check (at
   queue time and again in the worker) -> docker or binary run as a worker job -> results
   stored as evidence and linked to WSTG; a scanner hit is material for the judge, never a
   pass. Templates that may change state or are heavy are left out unless approved.

Order (each step committed on its own, PLAN updated with it):
- **S1** Scanners tab; move ZAP (`/t/<name>/tools/zap` -> `/t/<name>/scanners/zap`, keep a
  redirect from the old URL); extract what Nuclei will share from `zapgen`/`zap_run`/
  `zap_report` (plan approval + sha256, docker job with log tail/stop/timeout, credentials
  hand-over, report import -> WSTG links, alert filters) without changing ZAP behaviour.
- **S2** Nuclei (needs the template-to-WSTG mapping table in `catalog/`, like `catalog/zap/`).
- **S3** Arjun evidence + the probes reading its parameter list.
- **S4** Interactsh plan A: setup-kali step (server in docker on a dedicated port, token
  generated, firewall limited to the proxy), `deploy/openresty/interactsh.conf.template`
  for the network team, a check command (wildcard name resolves, a test interaction comes
  back), interactions list on Scanners, and the OOB payloads of the existing probes (blind
  SSRF/XXE, which stay manual today) and Nuclei using it.

Waiting on the owner for S4: the OOB domain, the proxy's public address, the wildcard
certificate.

S2 design (2026-12-06; first cut, the owner may adjust):
- **Plan** = a Nuclei config file (`-config`, keys are the long flag names) rendered from the
  Jinja template `catalog/nuclei/plan.yaml.j2` (`WSTG_NUCLEI_TEMPLATE` overrides it): targets
  from the scope record only; template folders `http/` and `ssl/` (not network/dns/code/
  file/headless/dast); excluded tags (dos, fuzz, intrusive, brute force, default logins =
  lockout, osint / token-spray = third-party hosts) and folders; chosen severities (default
  low..critical, info optional); rate limit (default 20/s), concurrency, timeout, retries;
  `follow-host-redirects` only (never off-host); `no-interactsh: true` until S4 (never a
  public OOB server). Proposal -> diff vs the approved plan -> approve with the sha256 seen.
- **Generic approval**: migration 0024 adds `scanner_plans` (scanner, target, tag, status,
  text, sha256, plan JSON) used by Nuclei through `scanplan.py`; ZAP keeps `zap_configs`
  (moving its rows is risk without gain; it can move later). `jobs` gets mode `nuclei` and
  `scan_plan` (the approved plan id, re-checked by the worker), plus `scanner_reports` /
  `scanner_hits` for the results of any scanner but ZAP.
- **Run**: `projectdiscovery/nuclei:v3.11.1` (`WSTG_NUCLEI_IMAGE`, pinned; ENTRYPOINT is
  `nuclei`) through `scanjob.py`; templates from `WSTG_NUCLEI_TEMPLATES` (default
  `<evidence root>/../nuclei-templates`, filled by setup-kali.sh) mounted read-only; argv
  forces `-duc -ni -nc -jle` whatever the plan says, and DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD;
  proxy `-proxy` from WSTG_HTTP_PROXY, `--add-host` for origin-direct; time limit
  `WSTG_NUCLEI_TIMEOUT` (2 h), memory `WSTG_NUCLEI_MEMORY` (2g).
- **Results**: the JSONL export stored as `nuclei-report` evidence; each hit indexed (template
  id, name, severity, URL, matcher) and linked to WSTG tests by `catalog/nuclei/wstg.yaml`
  (template tags / id / matcher name -> tests); shown on Scanners > Nuclei and on the WSTG
  page; a person marks a hit confirmed / false positive. A hit is material, never a pass.
- Not in the first cut: an authenticated scan (session cookie through `-secret-file` from the
  RAM folder), AI review of the hits, filters like ZAP's.

Capture fix (2026-12-06): "Start capture" opened no browser on Kali. capture.log showed
display :0 and "Chrome exited before it was ready (exit code 1)"; the desktop is an xrdp
session on :10.0 and the web service had no DISPLAY, so the default :0 was used. Now
`capture_run.pick_display` takes WSTG_CAPTURE_DISPLAY, else the service's DISPLAY, else the
desktop session's (`systemctl --user show-environment`, then the one X socket this user owns in
/tmp/.X11-unix), else :0, and capture.log names the source. Chrome's own output goes to
`<profile>/wstg-chrome.log` and its tail is quoted when Chrome exits early, with a hint for the
display and the locked-profile cases; a profile still held by a running Chrome of this host
(SingletonLock) is refused with its pid before launching (capture and warm-up).

Capture troubleshooting (2026-12-06, owner request): after the Kali restart the login failed in the
recorded browser with "Invalid User ID or PIN" (the site's answer to a failed reCAPTCHA) but
succeeded in the warm-up window (no debugging port). `wstg capture --rewarm` warms the profile
again before recording even when it is warmed; on the capture page a folded "Troubleshooting"
box holds "Warm up again first" and "Use the built-in browser instead", each with a folded "When
to use it", plus the stale-session-cookie case; the general explanation is folded into "How the
capture works". Lasting fix on the site's side: reCAPTCHA off for the tester's address on the test
environment, or Google's test keys.

Capture warm-up status (2026-12-06, owner: a whole walk was lost in the warm-up window, which
records nothing, and Stop was ignored there): the role table shows each profile as "warmed" or
"warm-up first"; while running, a red "WARM-UP - NOT RECORDING" box or a green "RECORDING" box
(from the capture log: warm-up opened / recorded browser launched); Stop or Discard during the
warm-up closes the warm-up window and ends with nothing stored (`warm_up_profile` returns False);
the warm-up Chrome's output goes to `<profile>/wstg-chrome.log`, not the capture log.
Then closing the warm-up window did not start the recording: a Chrome signed in to Google keeps
running in the background after its last window closes. The page now has a "Warm-up done - start
recording" button (a `proceed` file next to the stop file, `capture_run.wait_for_warm_up_end`):
the warm-up Chrome is ended with SIGTERM (cookies saved, profile released), the profile is marked
warmed, and the recorded browser opens.

Capture lost while storing (2026-12-06): after Stop and save the capture failed with
FileNotFoundError on `har-browse/.tmp-*/meta.json`. The worker's periodic `Runner.recover` removed
evidence temp folders older than 60 s that no job owned, and a long walk spent longer than that
between writing its HAR into the temp folder and the rename (the WAF/CDN scan of a big HAR).
`Store.begin` now names the folder `.tmp-<writer pid>-<hex>` and recover leaves it while the
writer lives (any folder after a day; old names by age as before). A recorded walk whose storing
fails is kept in `<target>/_capture/unsaved-<role>-<stamp>/` instead of being deleted.

Capture storing progress (2026-12-06, owner request): after Stop and save the browser closes
first and storing a long walk then takes minutes with nothing on the page, while Kill was offered
60 s after Stop. The capture now prints `  > stop:` progress lines (saving the pages, writing the
HAR with its size, slimming, storing it after the WAF/CDN scan, stored as vN) and the page shows
the last one ("Now: ..."). Kill is offered only when neither the capture log nor the process's
CPU time (sampled from /proc at each refresh into `_capture/cpu.json`) has moved for 5 minutes
(`STALL_AFTER`).

Evidence for manual steps (2026-12-06, owner: no evidence box on WSTG-CONF-11 step 5): steps that
ask the tester to record a result but had no evidence now have one - CONF-11 step 5
cloud-storage-tests (the write test), CONF-09 step 3 upload-type-tests, and new manual evidence
tls-other-ports (CRYP-01 step 8), cleartext-services (CRYP-03 step 7), hidden-path-access
(INFO-07 step 4), theharvester-results (INFO-01 step 4, domain). Steps left without one: those
whose result is a finding (CRYP-02/04, INFO-02/08 "record/write the finding") and INFO-04 step 2
(an intermediate host grouping).

Cloud storage found automatically (2026-12-06, owner request): new passive auto evidence
cloud-storage-urls (`wstg-cloud find`, local only) reads the top page, site assets, crawl, browser
capture (HAR, JSON-escaped URLs too) and the DNS records (a CNAME to a storage host = a custom
domain served from a bucket) and writes storage-urls.txt + storage-found.json grouped by bucket
with where each was seen, query strings removed, signed URLs summarised. Tools > Cloud storage
probe shows the buckets found with a tick box each, a box for URLs added by hand and a required
"who confirmed, and when"; "Record as confirmed by the owner" adds them to cloud-storage-ownership
(a new version, the earlier answers kept), so only owner-confirmed hosts are probed as before.
CONF-11 step 4 shows the new evidence (no new step: verdicts are keyed by step number).

Stale evidence on the WSTG page (2026-12-06, owner: WSTG-CONF-10 undecided): subdomain-cnames v1
was built while crt.sh failed; ct-crtsh was collected again (v2) but subdomain-cnames was not, and
only the AI noticed. A step whose automatic evidence read an older input now shows a "stale"
warning naming the input, with "Collect <id> again" (the stale run from that input: the
evidence and what reads it, earlier versions kept).

"Paste AI answer" (2026-12-06, owner request): the WSTG page header has a button next to Copy /
Save AI prompt that opens the existing "Import an AI answer" form (folded once a review exists)
and focuses it; the whole reply or only the JSON is accepted. One test round-trip without the
prompt/answer files.

`wstg-har stored` reads the rendered pages (2026-12-06, owner: WSTG-INPV-02 after a new capture):
the capture's DOM snapshots (`NNN-dom-<role>-<stamp>.jsonl`) were fed to the HAR reader and
printed "not a readable HAR file". They are now read apart: a marker found in a rendered page is
reported as displayed in the DOM (inserted by a script - a value an Ajax app shows is often only
there), also when a folder is given.

Long captures kept their later screens (2026-12-06, owner: WSTG-INPV-02 found no display of a
marker that the list screen showed): the 12/06 capture had 1596 responses and 1459 without a
body - the 20 MB text budget of the attach path was spent first come, first served, mostly on
the scripts every screen loads again, so the later screens were stored without a body; and the
DOM snapshots read only the main frame. Now a body seen before is kept once, scripts / styles /
other hosts get at most 6 MB of the budget, and once it is spent a page or data response of the
target keeps its first 100 KB from an 8 MB reserve; the DOM recorder also snapshots each frame of
the target host under its own URL. An earlier capture stays as it is: capture again.

Fix of the fix (2026-12-06): the next capture still lost the list screen. `_keep_text` took the
target host from the first response recorded, which was another host (analytics), so every page
of the target counted as "other host" and fell in the 6 MB asset share. HarBuilder now gets the
target host from the capture's start URL. The DOM recorder keeps each distinct state of a URL
(up to 100 per URL, oldest of a repeated URL dropped first when the 40 MB total is reached), as
postback screens all share Manager.aspx and only the last one was kept.

S3 delivered (2026-12-06):
- Evidence `hidden-params` (catalog/evidence/info.yaml): level active, heavy, not mutating (GET
  only), inputs katana-crawl + har-browse; `wstg-arjun` (`arjunrun.py`) picks up to 25 GET
  endpoints of the base host (query-taking and dynamic-looking first; static files and
  logout/delete-like paths left out), runs Arjun 2.2.x (`-i targets -oJ -m GET -t 2
  --rate-limit 10 -T 15 --disable-redirects`, `-d` with WSTG_PAUSE; never `--passive`, which asks
  third-party archives) and writes `hidden-params.json` (known / hidden names per endpoint),
  `arjun.json` (always, `{}` when nothing was found), `arjun.log`, `targets.txt`. Proxy: Arjun
  honours http(s)_proxy from the job env. Origin-direct tag: refused (Arjun resolves the name
  itself; the resolve patch covers Python in this package only).
- The active probes read it: `inject.gather(base, katana, har, arjun)` adds a GET per endpoint
  carrying the hidden parameters (base host only, whatever the file says); `--arjun DIR` on
  wstg-inject, wstg-ssrf, wstg-redir, wstg-errh; the 11 active evidence using them list
  hidden-params as an input (so an Active probes run collects it first), and the Tools-tab runs
  pass the latest version when there is one. WSTG-INFO-06's judge step lists it.
- Options taken from the Arjun 2.2.7 source (`arjun/__main__.py`); `arjun` is the Kali apt
  package (catalog/tools.yaml). To check on Kali: the first real run's time and request count
  per endpoint, and whether a WAF blocks the burst.

S2 delivered (2026-12-06), as designed above:
- `scanplan.py` + migration 0024 (`scanner_plans`, `scanner_reports`, `scanner_hits`, jobs mode
  `nuclei` + `scan_plan`). `nuclei.py`: draft from the scope record, Jinja plan
  `catalog/nuclei/plan.yaml.j2`, fence after rendering (`ALLOWED_KEYS`, targets, mount paths,
  `no-interactsh: true`; checked again by the worker), JSONL parse, WSTG links from
  `catalog/nuclei/wstg.yaml`, verdicts. `nuclei_run.py` on `scanjob.py` (origin-direct
  `--add-host` moved there from `zap_run.py`); evidence `nuclei-report` (log, plan, results,
  templates file count and newest time in meta). Page Scanners > Nuclei (plan / run / results,
  import of a hand-made run), "Nuclei open/hits" on the WSTG index, a Nuclei box on the WSTG
  page. CLI `nuclei-gen`, `nuclei-approve`, `nuclei-run`, `nuclei-import`; `tools-check` shows the
  image and the templates folder. setup-kali.sh: step "Nuclei" pulls the image and downloads
  the templates once (`--no-nuclei`, `--nuclei-update`).
- Flags taken from the v3.11.1 README help (not run here: no docker daemon in development).
  To check on Kali with the first real run: the config keys are accepted (`target`,
  `templates`, `exclude-templates`, `follow-host-redirects`), the templates mount is used
  without a download attempt, `-jle` writes the file, an empty run leaves no file or an empty
  one (both read as 0 hits), `-stats` lines in the log.
- Open: authenticated Nuclei (a session cookie through `-secret-file` from the RAM folder);
  AI review and filters of hits; the template-to-WSTG map is a first cut to refine with real hits.
- Also fixed: Scanners > ZAP highlighted the Tools tab.

S1 delivered (2026-12-06):
- Scanners tab (`web_scanners.py`, `scanners_tab.html`) between Tools and Compare: ZAP live,
  Nuclei and Interactsh listed as planned, the latest job of each.
- ZAP moved: `/t/<target>/scanners/zap` (endpoints `scanner_zap*`, template `scanner_zap.html`);
  the old GET URLs `/t/<target>/tools/zap[/approved.yaml]` answer 301 to the new place; the
  WSTG page links to Scanners > ZAP; the Tools tab no longer lists it.
- `scanjob.py`: the docker-job plumbing taken out of `zap_run.py` (docker env, image check,
  container name `wstg-<scanner>-<job>`, stop/kill, `--add-host`, proxy endpoint refusing
  credentials, one-time secrets file `<scanner>-<job>.json`, cookie masking, live log
  `_<scanner>-run/job-N.log` + tail, `run_container` loop, `run_single` job end,
  `latest_job`). `zap_run.py` keeps its public names as thin wrappers; ZAP behaviour unchanged.
- Left for S2, where Nuclei's needs are concrete: the plan approval (`zap_configs`: proposal,
  sha256, approve, hash-checked read) and the report import -> WSTG links / filters are still
  ZAP-specific; generalise them (a `scanner` column or a shared table, new migration) when
  Nuclei's plan is built.
- Fix after the first real run (killed with exit code 137 after the passive-scan wait, reported
  only as "no JSON report"): the container runs without `--rm`, so after it exits
  `docker inspect` tells whether its memory limit killed it (`RunResult.oom`), then
  `docker rm -f` removes it (also before a start and in `recover`); the item says "out of
  memory ... raise WSTG_ZAP_MEMORY" or "killed with SIGKILL from outside (host OOM?)". The JVM
  heap is 60 % of the limit (was 75 %): the spiderAjax browser runs in the same container. The
  kernel log of that run showed a memcg OOM with java at 1.6 GB resident and Firefox content
  processes holding the rest, so the template also sets spiderAjax `numberOfBrowsers: 2` (ZAP's
  default is one per CPU core); 8g is the advice for a large site.

### ZAP run from the tool (owner request, 2026-12-06): Z2 delivered
Stage (d) of the ZAP work: the approved plan runs as a worker job in docker.

Decisions (owner, 2026-12-06): credentials typed at each run (option A: one-time hand-over
file in a RAM-backed folder, never stored); the image pinned by default to
`zaproxy/zap-stable:2.17.1` (the newest stable tag on Docker Hub on 2026-12-06), 6 h time limit,
4 GB memory. docker is assumed installed; setup pulls the image.

Delivered:
- `zap_run.py`: preconditions (approved, sha256, agreement, scope: valid, base URL allowed, plan
  scope equal to the scope record's, origin IP authorized) at queue time and again in the
  worker; `docker run --rm --memory/--memory-swap --user uid:gid -v <temp version>:/zap/wrk
  -e HOME=/zap/wrk/.home -e ZAP_USER -e ZAP_PASS [--add-host fqdn:origin] <image> zap.sh -cmd
  -autorun /zap/wrk/plan.yaml [-config network.connection.httpProxy.*]`; JVM heap 75 % of the
  limit via `.ZAP_JVM.properties`; a loopback proxy is reached through `host.docker.internal`; a
  proxy URL with credentials is refused. Log streamed (credentials masked) to
  `_zap-run/job-N.log`, tail on the page; Stop/cancel -> `docker stop` then `docker kill`; timeout
  `WSTG_ZAP_TIMEOUT`. Result: zap-report version with zap.log, plan.yaml and the reports;
  complete only with a readable JSON report, then indexed through `zap_report.index_report`.
- Migration 0023: `jobs.mode` 'zap', `jobs.zap_config`. `runner.run_job` dispatches;
  `recover` stops orphaned containers.
- Web: section "3. Run ZAP" (checks, credentials, agreement, log tail, Stop), before "4. ZAP report" (filled by the run; the upload of a report of a run outside the tool is folded away there); CLI `wstg zap-run`.
- Config `WSTG_ZAP_IMAGE` (must be a version tag or digest), `WSTG_ZAP_TIMEOUT`,
  `WSTG_ZAP_MEMORY`; `setup-kali.sh` step "ZAP (docker image)" (`--no-zap`), docker group hint;
  `tools-check` shows whether the image is pulled.
- Tests: `tests/test_zap_run.py` with a fake docker (no container is started).

Follow-up (owner, 2026-12-06): the plan is a **Jinja template** (`catalog/zap/full-auth.yaml.j2`,
delimiters `<< >>` / `<% %>` / `<# #>` so ZAP's own `{{...}}` and `{%username%}` pass through);
`zapgen.render` fills it from the draft and refuses a result that is not YAML or whose
urls/includePaths differ from the scope record's. The page shows the whole rendered plan; a
diff appears only against an approved plan it would replace (the old diff against the raw
template showed the template's example host and read as if it were the target).

Follow-up (owner, 2026-12-06): login method **session** for a login ZAP cannot pass (CAPTCHA,
MFA). `login_plan` picks it when the captured login has a CAPTCHA or a second factor; the
Generate form / `zap-gen --auth auto|session|none` overrides it. The plan has no
authentication/users; a `replacer` job puts `Cookie: ${ZAP_SESSION_COOKIE}` on every request
to the target's URLs. At run time the cookie is pasted (web) / `ZAP_SESSION_COOKIE` or a prompt
(CLI), or taken from the latest har-browse storage state (`--cookie-from-capture`; the logged-in
role the plan was built from first, expired cookies left out, a capture that logs out flagged).
It is handed over like the credentials (one-time 0600 file, container env only, each value
masked in the log). ZAP cannot log in again: when the session expires, later answers are logged
out (the report import warns).

Fix (2026-12-07): the first real session run was logged out from its first request (117 of 131
checked answers). The replacer rule covered only `includePaths[0]`; with scope ports `80,443`
that is `^http://host/.*`, so no https request got the cookie. The template now has one rule per
include path (description numbered: ZAP keys replacer rules by it); `session.url` stays for an
older custom template. Test: `test_session_replacer_covers_every_scheme_of_the_scope`. Next
(owner, 2026-12-07): a session check before ZAP starts, then a resumable run in parts.

Session check before ZAP starts (owner request, 2026-12-07): delivered.
- `zap_session.py`: (1) static - the approved plan's Cookie replacer rules must cover the check
  URL and the base URL (the bug above is refused with no traffic); (2) the plan's
  `loginPageUrl` (else the base URL) fetched with and without the cookie in a child process
  (`python -m wstg.zap_session probe`, cookie on stdin, the job's env: upstream proxy and the
  origin-direct `WSTG_RESOLVE`); the child prints observations only (status, markers seen,
  login form, redirect to login, line-set similarity with digits/hex tokens masked), never
  bodies or the cookie; (3) `judge`: logged-out marker, a redirect to the login page, or the
  same page as the anonymous login page -> logged out; the logged-in marker, or a page that
  differs from the anonymous login page -> logged in (works with a poor logged-in marker);
  otherwise unknown.
- Worker: a 'session' run whose check says logged out fails before the container starts
  ("ZAP was not started"); unknown runs and the result message says so; the result is in the
  version's `meta.json` `session_check` ("skipped" when the tester ran anyway). Migration 0025
  `jobs.session_check` (0 = run anyway: the page's checkbox / `zap-run --no-session-check`).
- Web: "Check session" button in 3. Run ZAP (the check alone, no job); CLI `wstg
  zap-session-check TARGET [--cookie-from-capture]` (exit 0 / 1 / 3). Audit `zap.session.check`.
- Tests: `tests/test_zap_session.py`, session-check cases in `tests/test_zap_run.py`; checked
  by hand through the real child against a loopback server (live and dead cookie).
- Fix (2026-12-07, first real use): a fresh cookie was judged logged out because the logged-in
  page also showed the logged-out marker "SIGN IN". The comparison with the anonymous answer now
  comes first (a page clearly different from the anonymous login page is logged in, the marker
  then noted as unreliable); the marker alone decides only when the anonymous answer is not a
  login page. Each result now carries the facts (status, size, markers seen, similarity), and the
  Run section shows a failed job's reason in a warning box.
- Open: the check sees one page at the start only; a session that dies during the scan is the
  next step (the run in parts).

ZAP run in parts, resumable (owner request, 2026-12-07): Z3 delivered (to be checked on Kali
with the real image).
A session plan's cookie lives about 20 minutes on an ASP site; a 2-hour active scan cannot
finish on one cookie, and ZAP cannot resume an active scan. The tool splits the run and
remembers what is done.
- Two plans derived from the **approved** plan, mechanically (jobs removed, fixed import/export
  jobs added; env, context, scope, policy unchanged, so the approval still describes what runs):
  - discovery: replacer, passiveScan-config, spider, spiderAjax, passiveScan-wait,
    `export` (type har) of what was crawled - one container;
  - part: replacer, passiveScan-config, `import` (type har, a read-only mount of the part's
    requests), passiveScan-wait, activeScan, alertFilter, report - one container per part.
- Parts: the requests of the discovery export plus the capture's (har-browse) requests, in
  scope and not excluded, login request left out, Cookie/Authorization/Set-Cookie headers and
  responses dropped (so no session value reaches a file), deduplicated by method + path +
  parameter names, grouped by their first path segment into parts of at most
  `WSTG_ZAP_PART_SIZE` requests (default 40). The discovery export goes to a folder in the
  RAM-backed runtime dir (it holds ZAP's requests with the cookie), is slimmed at once and
  deleted; the slim part files (no cookies) live in `<target>/_zap-run/campaign-N/`, outside the
  evidence versions, and are dropped when the campaign is done.
- State: a campaign per (target, tag, approved plan): discovery done?, parts with status
  pending / complete / failed, which session (source) and job ran each, finished time. A run
  continues the open campaign: done parts are skipped. A newly approved plan starts a new one.
- Session: checked (zap_session) before discovery and before each part, and every
  `WSTG_ZAP_SESSION_EVERY` seconds (default 300) while a container runs; when it is logged out
  the container is stopped, that part stays pending, and the job ends "session expired after N of
  M parts: log in again and run again to continue".
- Reports: each part's JSON report is kept with the campaign (`_zap-run/campaign-N/`), outside the
  evidence; when the last part is done one zap-report version is committed with all part
  reports and a merged JSON, and that is indexed (a partial result is never a complete version).
  The page shows the campaign's progress (parts done / pending, alerts so far per part).
- Run option "in parts" (default on for a session plan, off for a login plan); the one-container
  run stays as it is. Hand-run YAML download unchanged.
- To check on Kali with the real image: the `export` / `import` job options of ZAP 2.17 (exim
  add-on), that an imported HAR request is active-scanned with the replacer's cookie.

Delivered: `zap_parts.py` (derive, plan_parts, slim, campaigns, merge_reports), migration 0026
(`zap_campaigns`, `zap_parts`, `jobs.zap_parts`), `zap_run._run_parts` / `_finish_campaign`,
`scanjob.run_container(append=, watch=)` (the periodic session check stops a container),
config `WSTG_ZAP_PART_SIZE` / `WSTG_ZAP_SESSION_EVERY`, the page's "Run in parts" and "Start
over" boxes and the campaign table (parts, status, alerts, job, session), CLI `zap-run --parts /
--no-parts / --restart`. A failed part (no report, out of memory) is marked failed and the next
run retries it; Stop, the time limit and an expired session leave the running part pending.
Grouping is by the first path segment (the language folder on a multi-language site).
Tests: the parts cases in `tests/test_zap_run.py` (derived plans, filtering and slimming,
merge, end to end with a fake docker, expiry before a part and during one, retry, restart, page).
Open: the merged report is imported only when the campaign is done (no partial alerts on the
page meanwhile); a part that keeps failing blocks the campaign's end until it passes or the
campaign is started over.
Job logs on the page (2026-12-08): `GET /t/<target>/scanners/zap/run/<job>/log` serves a ZAP
job's whole log (masked when written; `?part=N` = that part's section, `zap_run.log_section`);
the campaign table links each job and each part's log, the run box links the whole log above the
tail. A failed part's work folder is still removed, so the log is the only trace of why it failed.
HAR entries ZAP cannot import (2026-12-08, seen on Kali: one entry with response status -1 failed
a whole part's import, "Failed to find pattern: (HTTP/\d+...) +(\d{3})"): `plan_parts` leaves out
entries with no response (status outside 100-599), `slim` normalises `httpVersion` (h2/h3/lower
case/empty) and strips control characters from `statusText`; before each part's container
`repair_part_file` does the same to a part file written earlier, so an open campaign is retried
without starting over (the count left out goes to the log and the part's request count).
Report login-state false alarm (2026-12-08, seen on Kali: "93 of 100 checked responses logged out"
while the session checks kept passing; every Manager.aspx answer was 200, most were partial XSL /
AJAX answers with no header, and the chosen markers were "Google Chrome" / "SIGN IN"):
`zap_report.login_state` no longer counts a body without the logged-in marker as logged out; logged
out = a redirect to the login page, or the logged-out marker with no logged-in sign (the marker or a
fixed one of `catalog/zap/exclude.yaml`); a body with neither sign is not checked. `zapgen` keeps a
logged-in marker candidate only when it is on at least half of the captured logged-in pages
(`MARKER_COVERAGE`), sorted by how many show it. A report imported before is checked again only
by importing it again.
Readable ZAP alerts (owner request, 2026-12-08: "the alert table means nothing to me"): migration
0027 (`zap_rules`: ZAP's description / solution / references / CWE per report and rule;
`zap_alerts.otherinfo`, `.snippet` = the response around the evidence, `.request` = the request ZAP
sent with its Cookie / Authorization headers removed). The table shows one row per rule and
request (`zap_report.groups`; ZAP reports each parameter apart) with a verdict for the whole group
(`/scanners/zap/alerts/verdict`), hides Informational / decided / logged-out alerts (kept in the
session), and folds out what ZAP saw: the rule text, each parameter's attack / evidence / response
cut, a Replay link (`/tools/replay?zap_alert=ID` prefills the request; the person adds the cookie)
and, once confirmed, "Create a finding" (`/findings/new?zap_alert=ID` prefills title, summary,
reproduction steps from `zap_report.finding_draft`). A report imported before has no rule text,
cuts or requests until it is imported again.
Session headers out of stored ZAP reports (2026-12-08, found on Kali: the stored json-plus report
held the replacer's Cookie header): ZAP writes each request as sent, so `zap_report.scrub_*` removes
the Cookie / Authorization / Proxy-Authorization request headers (JSON: the lines of
`request-header`; HTML / text: the header values) and replaces the run's secret values (cookie
values, scan user and password) in every report file before it is kept - the one-go run, each part
before its reports are moved, and an uploaded report. Set-Cookie (the server's answer) is kept for
the cookie-flag alerts. `wstg zap-scrub TARGET [--dry-run]` cleans reports stored before: every
zap-report version (meta.json gets the new hash/size and a "scrubbed" note; audited) and the open
campaigns' part reports. The fake docker of the tests now writes the cookie and password into its
reports, so the existing "secret not in the evidence" checks cover both run paths.
ZAP results as additional evidence of other tests (owner request, 2026-12-08; no test depends on a
ZAP run): (1) the AI prompt of a test gets a "Scanner results" section - the ZAP alerts (one per rule
and request: risk, confidence, parameters, attack, evidence, other info, response cut, the person's
check, logged-out count, report warnings) and Nuclei hits linked to it, person-marked false
positives left out, with the rule that an alert is a lead and no alert never means safe
(`zap_report.prompt_lines`, `nuclei.prompt_lines`, `ai_files.scanner_material`; so `ai-run`,
`ai-bundle` and the prompt files carry it too); (2) `catalog/zap/wstg.yaml` links ZAP rules (by id
or alert name) to WSTG tests in addition to ZAP's own WSTG tags, read when alerts are shown (applies
to reports already imported; `zap_report.links`, checked by `check_map` in the tests); (3) a link
can name a step (`WSTG-SESS-02#2`): the WSTG page shows the alerts next to that step and the ZAP box
has a Step column, the prompt says "ZAP alerts for this step: N"; (4) a run in parts keeps the
requests ZAP found (`zap-requests.json` in the zap-report version: method, URL, query, form / flat
JSON body, no header) and `inject.gather` adds them (base host only, no logout / delete / login
path) to the candidates of wstg-inject / wstg-ssrf / wstg-redir / wstg-errh (`--zap {ev:zap-report}`
in their catalog argv, zap-report in `inputs`, passed by the Tools tab too); a report without that
file gives its GET alert instances with a query. A missing ZAP report changes nothing.

Open items (check on Kali with the real image):
- File ownership with `--user uid:gid` on the mounted folder, and ZAP honouring
  `HOME=/zap/wrk/.home` (its home and `.ZAP_JVM.properties`).
- The `network.connection.httpProxy.*` option names for ZAP 2.17, and that the `replacer` job's
  `req_header` rule adds the Cookie header when the request has none.
- `--add-host` for an IPv6 origin.
- While a container runs, `docker inspect` shows its environment (the credentials) to any user
  who may use docker; that group is root-equivalent on the host.

### Faster test runs (owner request, 2026-12-06): delivered
The suite had grown to 1107 tests and 9.5 minutes. Measured with `--durations`: about 1 s of
setup in every web test (the catalog parsed by `create_app`, 0.46 s, plus scrypt password
hashes), and a few tests that wait on purpose.
- `catalog.py` parses with libyaml's safe loader when present (0.46 s -> 0.08 s; checked equal to
  `yaml.safe_load` on every catalog file). Production benefits too.
- `tests/conftest.py`: an autouse fixture gives the tests a cheap pbkdf2 hash (production hashing
  unchanged).
- `slow` marker on the tests that wait deliberately (time-based injection, traversal callback
  timeouts, runner command timeouts).
- `scripts/test-changed.py`: runs only the tests a change can affect, without `slow` ones; core
  files (db, config, migrations, conftest, pyproject) select the whole suite. The whole suite still
  runs before a commit. Tested in `tests/test_test_changed.py`.

### ZAP alongside the tool instead of re-implementing it (owner request, 2026-12-06): Z1 delivered
The owner chose to use OWASP ZAP next to this tool rather than port its insertion points
(that earlier design, unifying the probes' insertion points, was dropped). This tool prepares ZAP's Automation
Framework plan from the evidence it already has and reads ZAP's report back.

Decisions (owner, 2026-12-06):
1. Stage one is download only: the plan can be downloaded only once approved. Running ZAP as a
   job is to be considered later.
2. Technology from whatweb, the response headers and nmap; retire.js results are read when a
   `retire*.json` is in the evidence.
3. The AI's false-positive verdict is a draft only; an alertFilter needs a person.
Additional requirements: link alerts to WSTG tests through their WSTG tags and show "ZAP" there;
warn on a CSRF-like / MFA / CAPTCHA login and use the browser method; `includePaths` start with
`^` and close the host with `/`; filters are rule + URL + parameter, broad regexes refused, with
the removed count and a review date; warn when many report responses look logged out.

Delivered:
- (a) `zapgen.py`: scope from Settings and scope only; `technology.exclude` through
  `catalog/zap/tech.yaml` (detected = kept; excluded only by an exclusive category or a
  `requires` rule; the rest "unknown", kept unless the AI decides); `excludePaths` from
  katana-crawl + har-browse through `catalog/zap/exclude.yaml`; login from the logged-in
  har-browse capture (credential values replaced by `{%username%}`/`{%password%}`, token-like
  values emptied). Each generation is a proposal (`zap_configs`, per tag) shown as a diff against
  the approved plan or the template; approval records the sha256 the admin saw; download checks
  the hash. Web: Tools > ZAP plan. CLI: `zap-gen`, `zap-approve`, `zap-yaml`.
- (b) `zap_ai.py`: plan prompt and alert prompt; JSON answers only, every value checked against
  what was offered (URL shapes, marker candidates found in the capture, unsettled technologies).
  The plan answer is kept in `_ai/zap/plan-answer.json` and merged on the next generation.
  CLI: `zap-prompts`, `zap-ai-import plan|alerts`.
- (c) `zap_report.py`: report import (traditional-json[-plus]) into the new `zap-report`
  evidence plus `zap_reports`/`zap_alerts`; WSTG link (index shows `ZAP open/total`, WSTG page has
  a ZAP section); logged-out check against the approved plan's markers (warning at 30 % of at
  least 5 checked responses); verdicts by a person; filters (`zap_filters`) made from a
  false-positive alert, checked by `check_filter`, with hits on the latest report and a review
  date (default 90 days, at most 365; overdue filters leave the plan). CLI: `zap-import-report`.
- Tests: `tests/test_zap.py` (synthetic evidence and report only).
- The template and the two tables live together in `catalog/zap/` (`full-auth.yaml.j2`, `tech.yaml`,
  `exclude.yaml`): they are input the program reads, like the rest of `catalog/`.

Open items:
- ZAP run as a job: delivered as Z2 (below).
- The first diff against the template is large: PyYAML drops the template's comments and
  re-indents. Later diffs (against the approved plan) are small.
- "ZAP" on a WSTG test means alerts carried that test's tag; a test without alerts is not shown
  to be safe by ZAP (ZAP reports alerts, not the rules it ran).
- The ZAP prompts are not in the anonymized bundle / `ai-run` paths yet; paste them only into an
  AI cleared for the target's data.
- ZAP technology names are taken from ZAP's Tech list; check them against the ZAP version on Kali.

### Tags and comparison of two conditions (owner request, 2026-12-04): T1 delivered
The owner wants to compare a site before and after putting it behind Cloudflare (lab domain
first): recon and active probes under both conditions, and the AI review of both side by side.
Recon is collected again after the change too, because recon that no longer works is itself a
security gain. Evidence may be collected again later, in part, under the first condition. The
requirements are in `VISION.md` (Tags, Compare page, and the additions to the WSTG index, WSTG
page, Findings and Automatic evidence sections).

Design decisions:
- **A tag is a condition, not a date** (`cf-off`, `cf-on`). It is put on evidence versions; a
  version can carry several. Collecting again under a tag makes a newer version of that tag.
- **One selected tag per target, in the database**, not per browser session: the worker and the
  CLI must agree with the web on what "collected" means. Tags are per target; a domain target
  and its FQDN targets each select their own (domain evidence follows the domain's selection).
- **`latest` follows the selected tag.** Dozens of modules read `<evidence>/latest` or
  `Store.load()`: the skip check, `{ev:ID}` inputs, stale detection, the Tools-tab probes, the AI
  prompts and bundles. Moving the link (`Store.relink`) makes all of them tag-aware without
  changing them. No tag selected = the newest complete version of all, as before, so existing
  targets behave the same until a tag is selected.
- A manual change under a tag is based on that tag's latest version, so manual evidence under a
  new tag starts empty.
- The selected tag cannot be switched while a job of the target is queued or running. A switch
  removes `.resume` folders (partial output of a resumable tool belongs to the other condition).
- Tag changes are recorded in the audit log (`tag.create`, `tag.select`, `tag.add`,
  `tag.remove`, `tag.add-latest`). `meta.json` keeps the tag selected when the version was made.

Delivered in T1:
- Migration `0017_tags.sql`: `tags`, `evidence_version_tags`, `selected_tags`, `jobs.tag`.
- `src/wstg/tags.py` (database side) and the tag methods of `evidence.Store` (`select_tag`,
  `relink`, `tag_version`, `untag_version`, `tag_latest`, `latest_rows` / `failed_rows` /
  `newest_row` in the selected tag).
- Runner: a job records its tag; "last attempt" of an evidence is looked up among the jobs of
  the selected tag, so a failure under one tag is not shown under the other.
- Web: tag list and `+` next to the target list, Tags page (add, select, tag the current latest
  versions), tag chip on every target page, tags per version on the evidence page (add / remove),
  note on the Automatic evidence tab. Writes are admin-only with CSRF.
- CLI: `tag-list`, `tag-add`, `tag-select`, `tag-set`, `collect --tag`.
- Tests: `tests/test_tags.py`, `test_collection_is_skipped_per_tag` in `tests/test_runner.py`.

Delivered in T2:
- Migration `0018_state_per_tag.sql`: `tag_id` (0 = no tag) in the keys of `step_verdicts`,
  `test_reviews`, `evidence_comments` and on `ai_reviews`; `finding_tags`. State that existed
  before is kept under no tag and copied to every tag the target already had (it was shared).
- `targets.py` / `ai_review.py` / `ai_files.py` read and write that state for the selected tag,
  so the WSTG index, the WSTG page, the reset button and the AI import follow the tag with no
  change to their callers. `tags.copy_state` (called by `Store.tag_latest`) copies verdicts,
  tester reviews, evidence comments and the newest AI review of each test to a tag that labels
  what is already collected.
- `_ai` per tag by the same trick as `latest`: real folders in `<target>/_ai-tags/<tag>/`
  (`_none` = no tag), `_ai` is a link moved by `select_tag`; the folder from before tags becomes
  `_none`. `wstg migrate` converts a target tagged before this (`Store.adopt_ai`). The `ai-*`
  commands take `--tag`.
- Findings: `finding_tags`, set when a finding is created under a selected tag or proposed
  again by an imported AI review; shown and editable on the finding page, listed on the Findings
  tab.
- Blocked (`edge.py`, migration `0019_blocked.sql`): block-specific signatures only (Cloudflare
  challenge / block / 10xx, AWS WAF, Akamai, Imperva, F5, Sucuri, ModSecurity, Azure Front Door) -
  a normal answer of a site behind a CDN (`cf-ray`, `server: cloudflare`, the bot script) is not
  a block. `entrypoints.fetch` and `replay.send` (the senders most probes use) count blocked
  answers and a `wstg-*` tool prints `EDGE-BLOCK: N of M responses blocked ...` at exit;
  `Store.commit` scans every new version (tool output, saved responses, HAR, DOM snapshots) and
  records `meta.edge` + `evidence_versions.blocked/blocked_note`. Shown as a chip on the lists
  and a box on the evidence page. The prompt marks such evidence `BLOCKED BY A WAF/CDN`, tells
  the AI to answer "-" (not pass) and names the tag; `ai_review.apply` refuses a pass on a step
  with blocked evidence (the browser captures excepted). The status of a version stays
  complete/failed, so a blocked collection is not collected again on every run.
- Tests: `tests/test_edge.py`, more in `tests/test_tags.py` and `tests/test_ai_review.py`.

Delivered in T3:
- `src/wstg/compare.py`: `build(cfg, db, cat, store, a_target, a, b, b_target=None)` reads both
  sides by (target, tag id) without changing the selected tag and returns one JSON-ready dict, used
  by the Compare tab, `wstg compare` and the export (`to_markdown`). A side is a `Side` (target +
  tag; tag id 0 / name '' = no tag). The two sides may be two tags of one target or two different
  same-type targets - two host names for the same web server - so evidence already collected on a
  CDN-less name (often untagged) is reused as it is; findings are matched by kind+subject across two
  targets, and a warning notes the two host names may be served differently.
- Evidence, in three groups (reconnaissance / active probes / manual and Tools-tab results), each
  ID with the newest version carrying each tag: collected / failed / not collected, blocked, text
  lines, files, bytes, and the probes' result words (`SUSPECTED-*`, `CONFIRMED-*`, `REFLECTED-*`,
  `ACCEPTED`, `FRAMED`) counted in the output. The amount measure is generic on purpose: it needs
  no per-tool parser and still shows "the crawl found 80% less". "Not collected" is never filled
  from the other tag.
- Origin exposure: public IP addresses in the evidence text of both tags (private, loopback and
  documentation ranges left out), with the evidence they appear in, plus the addresses of one
  tag only. Third-party addresses are listed too; the tester judges.
- Tests: status under each tag (as the index computes it, with the override), step verdict
  changes, the AI overall verdict, and a change class: new failure, fails under both (the
  application needs the fix), blocked by the WAF/CDN (mitigated, not fixed), fail to pass, other.
  As in the AI import, a challenge inside a browser capture does not count as blocked.
- Findings: recorded findings by the tags they carry; the findings the newest AI review of each
  test proposed under each tag, matched by kind and subject (or title), with both CVSS scores.
- Warnings: a bulk run (light / full / active) finished under one tag only (from `jobs.tag`),
  evidence collected under one tag only, AI reviews on one side only, different or unrecorded AI
  models. `wstg ai-run` now notes its model per answer in `_ai/answers/.models.json`.
- Web: Compare tab (two tag lists, summary, the sections above, Download Markdown / JSON;
  read-only, so guests can use it). CLI: `wstg compare TARGET TAG1 TAG2 [--format md|json] [--out FILE]`.
- Tests: `tests/test_compare.py`.

Delivered in T4:
- Known-attack-surface run (`--inputs-from TAG`, migration `0020`): `runner.input_paths` resolves
  `{ev:ID}` inputs from the newest complete version carrying the given tag on each input's owner
  (via `Store.tag_latest_dir`), instead of the owner's selected-tag `latest`. `jobs.inputs_from`
  carries it through the worker; each result's `meta.inputs_from` records it, shown on the evidence
  page. The web Active-probes form offers it; `enqueue` allows it only for the Active-probes run
  (or a single `--evidence`), since a recon run collects its own inputs. An owner with no version
  of the tag gives a missing input path, as an uncollected input does. This is the owner's "B run"
  (does the CDN stop a known attack surface); the ordinary run on the tag's own recon is the "A run".
- Run conditions per tag (`tags.conditions`, migration `0020`): free text (source address, proxy,
  WAF/CDN settings, origin-direct), set on the Tags page or with `wstg tag-conditions`, shown in
  the comparison header (`compare.build` carries `conditions_a` / `conditions_b`).
- Tests: `tests/test_tags_t4.py`.

Deferred to the open item below: a built-in run to the origin IP around the WAF/CDN.

### Accuracy review against the Tokumaru book (owner request): sections A-D delivered
Reviewed `book/tokumaru.txt` (徳丸本; a copyrighted reference, git-ignored, never committed)
against all 94 scenarios and the active probes. Findings and the full proposal are in
[`docs/accuracy-review-tokumaru.md`](accuracy-review-tokumaru.md): the catalog is already
mature, so the book yields targeted refinements, not a rewrite. Section A (high-confidence,
small) is implemented:
- `inject.py` `cmd` pack (WSTG-INPV-12): added `&& sleep 5`, `|| sleep 5`, and a bare-newline
  payload; argument/option injection (leading `-`, stopped by `--`) noted as a manual check.
- `inject.py` `crlf` pack (WSTG-INPV-15): now tries CRLF, LF-only, CR-only and a header
  continuation line, and names the shape in SUSPECTED-crlf.
- `openredir.py` (WSTG-CLNT-04): added bare `\marker` and `\\marker` bypass shapes; the
  whitelist substring/suffix bypass is noted as a manual sub-step.
- `traversal.py` (WSTG-ATHZ-01): added an overlong-UTF-8 `../` payload (`%c0%ae%c0%af`).
- Criteria/steps updated for INPV-12, INPV-15, CLNT-04, ATHZ-01. 926 tests pass.
Section B (medium; XSS contexts, charset, upload, mail) is implemented:
- `reflect.py` (WSTG-INPV-01): an unquoted-attribute value is now risky even when every HTML
  metacharacter is encoded (a space injects an event handler); a value that begins a
  URL-bearing attribute is reported URL-SCHEME-SINK (javascript:/data: runs with no
  metacharacter). New `url_scheme_sink` helper; `risky` extended for the unquoted case.
- `har.py` `xss-headers` (WSTG-INPV-01 step 3): counts non-UTF-8 charsets and explains the
  missing-charset UTF-7 sniffing and Shift_JIS lead-byte risks.
- Criteria/steps updated for INPV-01 (contexts + charset), BUSL-08/09 (double extension,
  served-as-HTML download, SVG/PDF-FormCalc specimens, store-outside-web-root pass) and
  INPV-10 (exact CRLF/body/MIME payloads + mail()/mb_send_mail 5th-arg → OS-command note).
Section C (criteria text only) is implemented: ATHN-03 (per-name lockout does not stop
reverse brute force / spray / credential stuffing / joe accounts), ATHZ-03/04 (role or
reference in a POST hidden field or cookie; menu-hiding is not authz; role x function
matrix) and SESS-02 (Secure = cookie integrity, fixation even for cookie-only sessions).
Section D (deep-read §4.14-4.17 against the Kindle screenshots) is done; the probes already
cover the automated parts, so the additions are text only: INPV-07 (php://filter XXE variant
+ disallow-doctype-decl/libxml/JSON defence), INPV-01 (JSON-as-text/html XSS: application/json
+ nosniff + escape < > via JSON_HEX_*), CLNT-04 (client-side fragment -> location.href
redirect; a ^https?:// scheme check still allows an external host). No code change needed.
The accuracy review against the Tokumaru book (sections A-D) is complete.

### Active probes automatic-evidence tier (owner request): Phase 1 delivered
The owner asked that the Tools-automatable Manual evidence be collectable in one batch after a
single owner/developer timing agreement, moving those items from Manual to Automatic evidence
and adding a third Automatic tier beside the read-only runs. Decisions with the owner: the new
tier is **Active probes**; the recon tiers are relabelled **Recon (light)** / **Recon (full)**
in the UI; only **self-driving** probes (they enumerate their own targets from the crawl/HAR)
are batched - interactive probes that need a tester-picked captured request (forge, race,
usage-limit, misuse, integrity/busl3, padding-oracle decrypt) stay on the Tools tab, and the
genuinely manual evidence (uploads, auth flows, IDOR, stored XSS) is untouched.

Model: `catalog.LEVELS` and `runner.MODES` gain `active`; `plan("active")` collects the
level-active evidence and excludes it from the recon runs (which also drop it and anything
mutating); `enqueue`/`enqueue_stale`/`stale_plan` require the owner's agreement for a mutating
**or** active evidence. New migration `0016_job_mode_active.sql` rebuilds `jobs` to allow
`mode = 'active'` (CHECK constraint; done without cascade-deleting `job_items`).

Phase 1 (no-browser probes) reclassified Manual -> `kind: auto, level: active` with an `argv`
that mirrors the probe's `*_run.py` invocation, `inputs`, `pause_args`, `timeout` and an
owner-agreement `load_note`: the injection packs (sqli, ldap, ssi, xpath, ssti, code, cmd,
crlf via `wstg-inject`), `xml-injection-tests` (`wstg-xxe`), `ssrf-tests`, `host-header-tests`,
`raw-request-tests`, `error-handling-tests`, `client-redirect-tests`, `cors-tests`. Each owning
WSTG step `operation` now points at Automatic evidence > Active probes (the Tools button
remains the per-probe alternative, writing the same evidence id). Web: the Automatic tab's
collect form relabels the recon radios and adds an **Active probes** radio plus an
owner-agreement checkbox the `auto_collect` route enforces; a new **Active probes** section
lists them. `evidence-classify` now groups active-level evidence under "needs the owner's
agreement". Provenance: active probes still run from the Tools tab and record item-level
inputs, so `provenance.outdated_results` covers them (auto recon evidence keeps version-level
`runner.stale_inputs`). Tests updated/added; `catalog-check` clean (136 evidence: 70 auto);
full suite green.

Phase 2 (browser/headless probes) delivered: reclassified `dom-xss-tests` (`wstg-domxss`),
`html-injection-tests` (`wstg-htmli`, +`--confirm`), `css-injection-tests` (`wstg-cssi`),
`resource-manipulation-tests` (`wstg-cres`), `clickjacking-tests` (`wstg-clickjack`),
`websocket-tests` (`wstg-ws`, inputs `site-assets`/`har-browse`) and `logic-validation-tests`
(`wstg-busl`) to `kind: auto, level: active`, plus the reflected-XSS confirm `xss-reflected-tests`
(`wstg-reflect confirm`, inputs `reflection-check`/`har-browse`). `html`/`css`/`logic` keep
`mutating: true`; the GET-only browser markers do not. `proxy_args` added where the probe
accepts `--proxy` (domxss, htmli, cres, clickjack, reflect). Each owning WSTG step
(CLNT-01/02/03/05/06/09/10, BUSL-01, INPV-01) now points at Active probes. The probes launch
headless Chromium (Playwright), so - like the other real tools - they are **to be verified
running headless under the systemd worker on Kali**; the Tools-tab path is already exercised
by the `*_run.py` tests. catalog-check clean (136 evidence: 78 auto); full suite green (937).

Still on the Tools tab / manual (by design): `web-messaging-tests` and `xssi-tests` are already
`after_capture` auto (their static view); their confirm adds to the same evidence id, so they
are not a separate active-batch evidence. `format-string-tests` stays manual (two packs -
`fmt-leak`/`fmt-crash` - map to one id, and `--pack` takes a single pack; `fmt-crash` may crash
the component, unsuitable for an unattended batch). `cloud-storage-tests` stays manual (needs a
`--urls` file and `--allow-host` list built from the cloud-storage-ownership evidence and the
scope, not a plain argv).

### M0 delivered
- uv project (`src/wstg/`), Python 3.12, Flask + waitress, pytest.
- Config from `WSTG_CONFIG` outside the repo; refuses config, evidence, or DB paths inside the repo (symlinks resolved).
- SQLite with numbered migrations (`src/wstg/migrations/`), backup before migrating an existing schema, rollback on failure.
- Users: admin / guest, 12+ character passwords, last active admin cannot be disabled, audit log.
- Web: login/logout, CSRF on every POST (login included), server-side role checks, client network allowlist (default 192.168.0.0/16 + loopback), security headers (CSP, X-Frame-Options), open-redirect guard.
- Main page shell (target selector + `+`, four tabs, all placeholders); admin user page.
- CLI: `check-config`, `migrate`, `user-add`, `user-passwd`, `user-disable`, `user-list`, `serve`.
- Fixed during smoke test: waitress dropped nginx's `X-Forwarded-For` by default, which would have made every client look like 127.0.0.1.

### M7 delivered
- `src/wstg/prompt.py`: prompt with criteria, notes, steps with verdicts and rendered commands, every referenced evidence (collected date, version, command and exit code, text items and small text files cut at 6000 characters, 60000 in total; screenshots listed by caption; binary files listed), findings already recorded, and the requested answer format (verdicts, impact, reproduction, CVSS vector with rationale). Missing evidence is written as NOT COLLECTED.
- HAR files are never included (cookies and tokens). The button's tooltip reminds the tester to paste only into an AI chat the engagement allows.

### M6 delivered
- Migration `0005_findings`: title, status (open / in progress / closed), summary, impact, reproduction, CVSS vector and rationale, created / updated / closed dates. No severity column.
- `src/wstg/cvss.py`: CVSS v3.1 base score per the FIRST specification (Roundup from Appendix A), checked against calculator values; severity always computed from the vector. `/api/cvss` serves it to the page, so the formula exists once.
- `src/wstg/findings.py` + `web_findings.py`: findings tab (link, source WSTG, status, score and severity, updated; highest score first), create from a WSTG page, detail / edit (admin), closed date set on close and cleared on reopen, audit log with the previous values of changed fields. WSTG page lists the test's findings with a "Create finding" button. Metric selects build the vector and show the score live.

### M5 delivered
- Migration `0004_jobs`: `jobs` (queued / running / cancelling / done / cancelled / interrupted, heartbeat) and `job_items` (pending / running / skipped / complete / failed / refused / cancelled).
- `src/wstg/runner.py`: plan (automatic evidence of the target's type; light skips `level: full`; heavy last), one active job per target, worker that runs one job at a time. Per command: render placeholders (`{out}` = temp folder of the new version), refuse unfilled placeholders, `check_command` against the scope record, no shell, no stdin, own process group, timeout, 200 MB stdout cap, cancel while running (kills the process group). Complete only when the exit code is in `ok_exit_codes` and every declared output exists; otherwise a failed version is kept for review but never becomes `latest`, and is retried next time. Completed evidence is skipped (resume). On start the worker marks jobs of a dead worker as interrupted and removes temp folders.
- Commands get a clean environment (PATH, HOME, LANG, ...); `WSTG_HTTP_PROXY` sets http(s)_proxy for them; proxies from the worker's own environment are dropped.
- CLI: `wstg worker [--once]`, `wstg collect TARGET [--mode] [--run]`. Setup script installs `wstg2-worker` next to `wstg2-web`.
- Automatic evidence tab: light / full collect, job progress (refreshes every 5 s), cancel, per-evidence collected / failed state, worker hints (waiting, stalled). Evidence page shows the command that ran, exit code, duration, and failed versions.
- Editing a text item keeps its file name, so `{ev:ID}/stdout.txt` stays valid after an edit.
- Not yet checked: the real catalog tools against a lab target on Kali (tests use local harmless commands only).

### M4 delivered
- Migration `0003_evidence`: `evidence_versions` index (source manual / auto / edit, status complete / failed, item count).
- `src/wstg/evidence.py` store: `<root>/<target>/<evidence id>/v0001/` with `meta.json` and `items/`; every change (add images / file / text, edit caption or text, remove) writes a full new version; unchanged files are hard links; temp folder + fsync + rename under the DB write lock; `latest` symlink replaced atomically, only for complete versions; an indexing failure moves the folder back and removes it.
- Web (`src/wstg/web_evidence.py`): evidence page with version banner and history, capture box adapted from mine.wstg (`static/capture.js`: paste / drop / choose, several images with captions, one version per save), file upload, text, edit and remove. Domain evidence opened from an FQDN target redirects to the domain target; writes go to the owner only.
- Serving: only PNG/JPEG (checked by magic bytes on upload) and text are shown inline; everything else is a download (`application/octet-stream`, attachment) with a sandbox CSP, so uploaded HTML/SVG never runs in the tool's origin.
- The WSTG index counts collected evidence (status `started`); the WSTG page and the manual evidence tab show collected date, version, and item count.
- Not yet checked in a real browser: clipboard paste into the capture box (only the upload path was tested with curl).

### M2 delivered (and M3 so far)
- Migration `0002_targets`: `targets` (domain / FQDN, parent), `scopes` (allowed hosts and ports, base URL, authorization reference, validity period), `step_verdicts` (no row = `-`).
- `src/wstg/targets.py`: host name validation (FQDN must be under its parent), default scope (target host, ports 80/443, not usable until authorization and dates are set), `check_command` (extracts hosts and ports from the rendered argv; refuses unknown hosts, ports, expired or unauthorized scope; domain targets passive only), WSTG status, verdicts with audit log.
- Web (`src/wstg/web_targets.py`): `/t/<target>/...` pages, target selector with `+` (admin), WSTG index (tests for the target type, status, WSTG page link, OWASP link), settings and scope page, automatic evidence tab (definitions only), WSTG page (overview, pass/fail, notes, steps with verdict select and reset, commands with placeholders and `{ev:ID}` filled in, copy buttons, evidence list with sharing, AI prompt copy). Merged tests redirect to the test they were merged into.
- Clipboard copy falls back to `execCommand` because `navigator.clipboard` needs HTTPS and the tool runs on plain HTTP for now.
- Evidence folders: `<evidence root>/<target>/` created with the target; `{ev:ID}` points to `<evidence root>/<owner>/<ID>/latest` (owner = the target, or its parent domain for domain evidence). The `latest` link is created by M4/M5.
- Scope check also treats bare host-like arguments as contacted hosts (fail closed); a test runs every catalog command through a standard scope.
- Open: step verdicts are keyed by step position; reordering steps in a scenario later would move verdicts (add stable step keys if that becomes a problem). Deleting or renaming targets is not offered.

### M1 so far
- `catalog/wstg_index.yaml`: 97 WSTG v4.2 tests with one-line summary, target types (domain: INFO-01; both: INFO-04, CONF-10), OWASP page path checked against the OWASP/wstg v4.2 file list, merged tests (INFO-09, INPV-03, ERRH-02).
- `src/wstg/catalog.py` + `uv run wstg catalog-check [-v]`: loader and validator (unknown keys, duplicates, references, placeholders, domain = passive only, heavy = full + load_note, manual evidence has no command). Placeholders are replaced by name only, so curl globs and `%{http_code}` pass through.
- Evidence: 34 definitions (23 auto, 11 manual) in `catalog/evidence/{core,info,cryp}.yaml`; `ok_exit_codes` for tools that exit non-zero with usable output (wget 8).
- Scenarios: INFO-01 to 08 and 10, CONF-01 to 11, IDNT-01 to 05, CRYP-01 to 04 (29).
- CONF (from cld_owasp_wstg criteria, reworked for automatic evidence): new evidence in `catalog/evidence/conf.yaml`:
  - light: `default-content` (28 default, status, sample, console paths and asset folders, bodies kept), `admin-paths` (25 administrative paths), `backup-files` (30 backup, config, dump, repository names; bodies kept, prompts show file names only), `http-methods` (OPTIONS / and *, TRACE with a marker header, HEAD, unknown method WSTGX, empty POST with and without three method override headers; nothing that changes data).
  - full/heavy: `http-methods-write` (PUT, GET, DELETE, GET of /wstg-put-test.txt), `content-ffuf` and `backup-ffuf` (SecLists common.txt, the latter with 6 backup extensions; WSTG_PAUSE aware).
  - manual: `firewall-rules`, `file-permissions` (from the owner), `subdomain-cnames` (domain; tester's DNS loop).
  - 8 finding kinds (default-content, admin-interface-exposed, http-method-enabled, hsts-missing, cross-domain-policy-permissive, file-permission, subdomain-takeover, cloud-storage-public); `seclists-web-content` in tools.yaml.
  - Auto-run steps read every collected output (port lists, Nikto JSON, page markers, directory listings, repository markers, ffuf results, archived backup names, Allow headers, TRACE echo, HSTS max-age, CNAME chain, unclaimed-resource messages, storage URLs); AI tasks judge each test. Still manual: firewall rules and file permissions from the owner, extension variants and archived files (requests built from earlier results), default credentials, subdomain responses and cloud storage checks (hosts outside the target's scope), writes to storage.
  - curl arguments of the four light evidence and http-methods-write checked against a loopback server.
- IDNT (`catalog/evidence/idnt.yaml`): `auth-pages` (light; 20 login, registration, reset paths plus WordPress REST users and ?author=1, with redirect targets and bodies; ATHN will reuse it); manual `role-definitions`, `role-matrix` (input for ATHZ), `registration-tests`, `provisioning-process`, `enum-tests`. Auto-run: paths per role from the HAR captions (perl, ids normalized to :id, static files dropped; stays out of the prompt), registration and user management links in the crawl, form fields, public user lists, e-mail addresses and naming patterns in pages. AI tasks draft the role matrix and judge each test. 5 finding kinds. Manual on purpose: everything that needs logged-in accounts or the owner (role definitions, registration abuse, disabling an account, enumeration comparisons through forms with CSRF tokens; a curl comparison command is given for simple forms).
- Open: the remaining categories, and checking tool options on Kali (e.g. katana `-ct`). Commands were not run against any host.

### M1 ATHN delivered
- `catalog/evidence/athn.yaml`: two light auto evidence that send no credentials — `login-http` (one plain-HTTP GET per common login/reset/registration path, headers only, "code content-type URL -> redirect" per path, to tell an HTTPS redirect from a form served over HTTP) and `alt-auth-endpoints` (one GET per common API/mobile/legacy login endpoint, presence only, for the ATHN-10 channel comparison); nine manual evidence for the parts that need a test account and send login attempts (default credentials, lockout, bypass, remember-me, cache, password policy, security question, reset, alternative channels), each with the exact capture and the load note.
- Scenarios WSTG-ATHN-01 to 10 (`catalog/wstg/`): auto-run steps read only collected evidence (HTTP-login redirect and form-action scheme for ATHN-01; product fingerprints and installer paths for ATHN-02; CAPTCHA markers for ATHN-03; protected/role paths from the crawl for ATHN-04; autocomplete and password-field attributes for ATHN-05/07; security-question markers for ATHN-08; change/reset entry points for ATHN-09; answering endpoints for ATHN-10). Everything that submits credentials, locks accounts, or needs a logged-in session stays a manual step with a concrete curl/operation and a load note; each test ends with an `ai_task` verdict step.
- 10 finding kinds added to `catalog/finding_kinds.yaml` (credentials-over-http, default-credentials, weak-lockout, authentication-bypass, remember-password-weakness, sensitive-page-cached, weak-password-policy, weak-security-question, weak-password-reset, weaker-alternative-channel).
- `tests/test_athn.py`: ATHN-01 and ATHN-10 auto-run against synthetic evidence (HTTP form served without redirect flagged, dead endpoints dropped), every ATHN page renders. `catalog-check` clean (39 scenarios, 64 evidence); full suite 164 passed.
- Not run against any host; `login-http` and `alt-auth-endpoints` argv (curl `--next` chains) and the manual-step commands still to be checked against a lab target on Kali.

### M1 ATHZ delivered
- `catalog/evidence/athz.yaml`: four manual evidence (traversal-tests, authz-bypass-tests, privilege-escalation-tests, idor-tests). Authorization testing replays requests with each role's session and sends payloads that touch other test users' data, so it cannot be driven blindly by the tool; the role matrix (WSTG-IDNT-01) and the per-role HAR (har-browse) are the inputs, and every active step uses dedicated test accounts and test data with a load note.
- Scenarios WSTG-ATHZ-01 to 04 (`catalog/wstg/`): auto-run steps read only the crawl and collected pages to surface candidates — file-naming parameters for ATHZ-01, admin-like and UI-hidden endpoints for ATHZ-02, role-carrying fields for ATHZ-03, object-reference parameters and numeric path segments for ATHZ-04. The actual replays and payloads are manual steps with concrete curl examples; each test ends with an `ai_task` verdict (ATHZ-01 and ATHZ-03 report their two sub-kinds / directions separately).
- 5 finding kinds added (path-traversal, file-inclusion, authorization-bypass, privilege-escalation, insecure-direct-object-reference).
- `tests/test_athz.py`: ATHZ-01 and ATHZ-04 candidate extraction against synthetic crawl output (file params vs. id= distinguished; numeric references vs. static assets), every ATHZ page renders. `catalog-check` clean (43 scenarios, 68 evidence); full suite 170 passed.
- Not run against any host; the manual-step commands (traversal/IDOR curl, role replays) to be checked against a lab target on Kali.

### M1 SESS delivered
- `catalog/evidence/sess.yaml`: eight manual evidence for the logged-in behaviour that needs a test account (cookie-attr-tests, session-reissue-tests, session-exposure-tests, csrf-tests, logout-tests, timeout-tests, session-puzzling-tests, hijacking-tests), each keeping token values inside evidence. Anonymous cookies and their attributes are reused from `session-token-samples` (cryp.yaml); the login responses come from the per-role HAR (har-browse).
- Scenarios WSTG-SESS-01 to 09 (`catalog/wstg/`): auto-run steps read only collected evidence — anonymous Set-Cookie list with the value masked (SESS-01), a perl check of Secure/HttpOnly/SameSite per anonymous cookie (SESS-02), session id in URLs / client storage / error bodies (SESS-01/04), anti-CSRF token fields in forms (SESS-05), cookie Max-Age/Expires (SESS-07), and transport evidence (SESS-09). All token values are masked in the output. The active, logged-in checks (reissue, logout, timeout, puzzling, hijacking, CSRF replay) are manual steps with concrete curl/operations and load notes; each test ends with an `ai_task` verdict. Cross-links: SESS-01↔CRYP-04 (predictability), SESS-02 (Secure)↔SESS-09, ATHN-06 (back button)↔SESS-06.
- 10 finding kinds added (cookie-missing-httponly, cookie-weak-samesite, cookie-scope-broad, session-fixation, session-token-exposed, csrf, weak-logout, weak-session-timeout, session-puzzling, session-hijacking); SESS-01 reuses the existing predictable-token, SESS-02 reuses cookie-without-secure.
- `tests/test_sess.py`: SESS-01/02/04 auto-run against synthetic cookie and crawl evidence (value always masked, missing attributes flagged per cookie, token in URL and error body found), every SESS page renders. `catalog-check` clean (52 scenarios, 76 evidence); full suite 182 passed.
- Note: a step that references several evidence ids runs its auto-run command only when all are collected (analysis.run marks it "missing" otherwise); SESS reuses this as IDNT-04 does, relying on the light evidence being collected together.
- Not run against any host; the manual-step commands to be checked against a lab target on Kali.

### M1 INPV delivered
- 18 scenarios WSTG-INPV-01 to 19 (`catalog/wstg/`); INPV-03 (HTTP verb tampering) stays merged into CONF-06 and redirects there. Covers reflected/stored XSS, HPP, SQL/LDAP/XML(+XXE)/SSI/XPath/mail/code/command/format-string/template injection, incubated vulnerabilities, HTTP splitting/smuggling, raw-request handling, Host header injection, and SSRF.
- Injection is active and context-specific, so the actual payloads are manual steps with concrete curl/sqlmap/ncat examples against a scoped test target and test data; heavy or disruptive ones carry load notes (sqlmap, request smuggling, oversized raw requests). Auto-run steps read only the crawl to surface candidate inputs (parameter names, form fields, URL-taking/command-building/evaluation/mail/XML parameters, .shtml pages). Each test ends with an `ai_task` verdict; INPV-07 and INPV-15 report their two sub-kinds separately.
- One harmless light auto evidence added, `host-header-probe` (`catalog/evidence/inpv.yaml`): a single GET with a forged Host/X-Forwarded-Host marker; INPV-17 step 1 auto-run greps the saved headers/body for the marker to flag Host-header trust. Passes the standard scope check (the marker is a header value, not a contacted host). The 18 manual evidence are also in inpv.yaml, each keeping retrieved data to a summary and test data removable.
- 20 finding kinds added (reflected-xss, stored-xss, http-parameter-pollution, sql-injection, ldap-injection, xml-injection, xxe, ssi-injection, xpath-injection, mail-injection, code-injection, command-injection, format-string-injection, incubated-vulnerability, http-response-splitting, http-request-smuggling, request-parsing-weakness, host-header-injection, server-side-template-injection, ssrf); INPV-11 also reuses file-inclusion, INPV-16 reuses unprotected-path.
- `tests/test_inpv.py`: INPV-01/19 candidate extraction (parameter vs URL-taking parameter), INPV-17 probe reflection, every INPV page renders, INPV-03 redirects to CONF-06. `catalog-check` clean (70 scenarios, 95 evidence); full suite 204 passed.
- Not run against any host; all injection payloads/commands to be exercised against a lab target on Kali.

### M1 ERRH / BUSL / CLNT / APIT delivered (catalog complete)
- 24 scenarios finish the catalog: ERRH-01 (ERRH-02 merged here), BUSL-01 to 09, CLNT-01 to 13, APIT-01. All 94 WSTG v4.2 scenarios now exist (97 tests, 3 merged: INFO-09→INFO-08, INPV-03→CONF-06, ERRH-02→ERRH-01); `catalog-check` reports 0 tests without a scenario.
- Three new harmless light auto evidence (headers/bodies only, nothing changed): `error-probes` (a few error-triggering GETs; ERRH-01 auto-run greps the bodies for stack-trace/SQL/internal-path markers), `cors-probe` (GET with an untrusted Origin; CLNT-07 auto-run flags a reflected/wildcard/null Origin combined with credentials=true), `graphql-introspection` (a read-only `{__schema{types{name kind}}}` to common endpoints; APIT-01 auto-run reports which bodies expose `__schema`). The two-field innermost selection avoids `{name}` being read as a `{placeholder}`.
- Business logic (BUSL) depends on the application's rules and needs test accounts, so it is manual throughout; CLNT and APIT confirm in the browser/DevTools. Auto-run steps otherwise read only the crawl, `site-assets` (DOM sources/sinks, postMessage, storage, dynamic resource URLs, SWF), and `http-root-https` headers (clickjacking) to surface candidates. Each test ends with an `ai_task` verdict. Load notes on the disruptive ones (BUSL-05/07 repetition, BUSL-09 uploads, APIT-01 deep queries).
- ~44 finding kinds added across ERRH/BUSL/CLNT/APIT; CLNT-01/02 share dom-xss-tests, INPV-11 reuse noted. Per-test manual evidence added in `catalog/evidence/{errh,busl,clnt,apit}.yaml`, each keeping retrieved data to a summary.
- Scope-check refinement (`targets.contacted`): a URL or host inside a `-H`/`--header` value is request content, not a connection target, so it is no longer read as a contacted host (fixed a false positive on `cors-probe`'s untrusted Origin). New test `test_header_values_are_not_treated_as_contacted_hosts`; the connection URL is still checked.
- `tests/test_errh_busl_clnt_apit.py`: ERRH-01 marker scan, CLNT-07 danger/safe CORS branches, CLNT-09 missing frame headers, APIT-01 introspection detection, every page renders. Full suite 234 passed.
- Not run against any host; all probes and manual commands to be exercised against a lab target on Kali.

### Per-test tester annotations: manual status override and tester review (owner request)
- Migration `0010_test_reviews`: one row per (target, test) with `tester_review` (text) and (0010) a `no_need` flag; `0011_status_override` generalises the flag into `status_override` (`''`/started/pass/fail/`no need`) and backfills `no_need = 1` rows to `status_override = 'no need'`. A row with no override and an empty review is removed. Independent of step verdicts and AI reviews, so `Reset test` does not touch them.
- Manual status override (owner asked for the tester to change the status directly): the WSTG page head has a Status dropdown (admin) with `auto (<computed>)`, `started`, `pass`, `fail`, `no need`. `auto` (empty) uses the status computed from the step verdicts; any other value overrides it on the WSTG page and the index (and its count). Step verdicts are always kept, so clearing the override restores the computed status. `no need` is the motivating case (for example WSTG-APIT-01 GraphQL when no GraphQL is used). A fifth status `no need` was added to `tmod.STATUSES`; `tmod.STATUS_OVERRIDES` is the settable set. `targets.set_status_override` / `test_review` / `test_reviews`; invalid values are refused; `POST .../status` (admin).
- Tester review: an optional, editable free-text review per test, shown next to the AI review (`POST .../tester-review`, `targets.set_tester_review`). Admins edit it; guests see it read-only. Kept when the status override changes.
- UI: a `statusclass` Jinja filter maps a status to its CSS class (handles the space in "no need"); `.status.s-noneed` style added. Both new endpoints are admin-only and reject merged or unknown tests.
- Tests in `tests/test_web_targets.py` (override to any status on page and index, invalid refused, clear back to auto, tester review persistence and guest read-only, row removal, admin-only, merged/unknown rejected) and `test_header_values_...`; full suite 237 passed.
- Note: this extends the VISION status set (`-`, started, pass, fail) with `no need` and lets the tester override the computed status, at the owner's explicit request.

### Stale evidence: collect again what read an older input (owner request)
- Problem: a job collected a dependent again only when its input got a new version in the same job; a new `har-browse` capture (or katana-crawl collected on its own) left reflection-check, entry-points, session-reissue, etc. "collected" and silently based on the old input.
- Each automatic version now records the input versions it read (meta `inputs`: `{id: {owner, version}}`, `runner.recorded_inputs`). `runner.stale_inputs` reports an input whose newest complete version differs; a version from before this change is compared by date.
- Migration `0015_job_stale`: `jobs.stale`. `runner.enqueue_stale` / `stale_plan`: every collected automatic evidence with a newer input, plus what reads one of those, in input order; `from_ids` keeps only the dependents of given evidence (`dependents`, transitive). Light mode keeps light-level evidence only (all HAR dependents are full). Mutating evidence needs the owner's agreement (`--agree`); after-capture evidence needs its capture. Never-collected evidence is left to the normal run. In a stale job an item is skipped once it is up to date, so an interrupted run goes on with what is still stale (no `force`).
- CLI: `wstg collect TARGET --stale [--from ID ...] [--mode light|full] [--agree] [--run]` (default mode full); `wstg capture` prints the command when the new capture makes collected evidence stale.
- Web: Automatic evidence tab shows a `stale` chip and a "Stale evidence" section with *Collect stale again (N)* (admin, CSRF; heavy ones named in the confirm); Browser capture page offers *Collect dependents again (N)* for har-browse / har-logout / har-timeout; the evidence page's "Depends on" marks an input newer than the one read.
- Owner's decisions: any new har-browse version (any role) marks all its dependents stale; re-collection is started by a button, never automatically.
- Tools-tab probe results (part D): `src/wstg/provenance.py`. Each `*_run.start` records in its state.json the evidence versions its argv reads (`from_argv`: resolved `<target>/<evidence>/vNNNN` folders, so har-browse, katana-crawl, reflection-check, ...); the Add button stores them on the added item (`Item.inputs`, also on the XSS screenshots). Display only, re-running stays the tester's choice: the tool page warns "The last run read an older input: har-browse v1 (now v2)"; the evidence page marks each such item stale or "made from ... vN"; the Manual evidence tab shows a `stale` chip; the Automatic evidence tab's Stale evidence section and the Browser capture page list the evidence whose newest probe result (last item with recorded inputs) came from an older input. Results added before this change carry no record and are not flagged. Tests: `tests/test_provenance.py`.
- Race probe (WSTG-BUSL-04 step 2), Usage-limit probe (BUSL-05 step 2), and Misuse probe (BUSL-07 step 1) now take several requests, owner request: each Tools page lists the capture's state-changing requests with checkboxes (Check all / Uncheck all, like the other request-picking tools) instead of radio buttons; at least one must be ticked (no "all by default", since a race performs the action). `--request N` of `wstg-timing race`, `wstg-limit`, and `wstg-misuse` is repeatable; the chosen requests are probed one after another (for the race, one concurrent burst each, never two requests at once), the stop file is checked before each, and a summary lists each request's verdict. Exit 4 only when no request got any answer. The web start routes share `_chosen_requests` (refuses an unlisted value). Tests: multi-request and stop-between-requests cases in `tests/test_timing.py`, `tests/test_limit.py`, `tests/test_misuse.py`; multi-select in the three `*_run` tests.
- Tests: `tests/test_runner.py` (recorded inputs, stale plan and job with a transitive dependent, resume, date fallback, mutating / waiting capture left out), `tests/test_web_targets.py` (tab, evidence page, capture page, guest refused, job queued).

### M9 part 2 delivered: browser HAR capture (`wstg capture`)
- `src/wstg/capture.py` + `wstg capture TARGET [--role NAME] [--url URL] [--headless]`: drives a headful Chromium (Playwright) on the Kali host so the tester logs in and walks the target by hand (no login automation, owner's choice); the session is recorded to a HAR and the context's storage state (cookies, localStorage, sessionStorage) is saved, both stored as a new `har-browse` version via the existing evidence Store (`items/*.har`, read by `wstg-har` and the wired WSTG steps). Replaces the manual "Preserve log → Save all as HAR → upload" steps; login/navigation stay manual.
- Scope-enforced: an FQDN target only (a domain target is passive); the scope record must be authorized and valid; the start URL's host and port must be in scope. Hosts contacted during the session are recorded and the result reports any out-of-scope hosts (not blocked, so third-party resources still load — the tester is responsible, as with Burp). The HAR and storage state hold real secrets, so they stay in the evidence folder and never enter a finding or the AI prompt (prompt excludes HAR; `wstg-har` prints no values).
- Launch model (owner chose CLI): the browser window opens on the host that runs the command, so the tester works on the Kali desktop (or VNC). A web-UI button was declined to avoid launching a GUI browser from the loopback web service.
- Dependency: `playwright>=1.49` added; `setup-kali.sh` installs the browser (`playwright install --with-deps chromium`, or just `chromium` under `--no-packages`). Playwright is imported lazily inside the driver, so the rest of the app and the tests run without it.
- `tests/test_capture.py` uses a fake browser driver (no real Chromium): stores HAR + storage state as `har-browse`, flags out-of-scope hosts, and refuses a domain target, an unauthorized scope, an out-of-scope start URL, and an empty recording. Full suite 259 passed.
- HAR acquisition unified on `wstg capture`: the shared `har-browse` evidence description (catalog/evidence/core.yaml) now prefers `wstg capture {fqdn} --role ROLE`, with the F12 / "Save all as HAR" flow as a fallback, so every HAR-using test (SESS, CRYP, INFO...) gets the new capture method in one place. ATHN-01 step 3 records with it; SESS-02 step 3 points at it.
- Session fixation (WSTG-SESS-03) reuses the login HAR (no separate capture): the new auto evidence `session-reissue` runs `wstg-sess` (`src/wstg/sessionscan.py`, stdlib) which reads `har-browse` (inputs: [har-browse]), finds the login POST (a password field in the body), reads the session identifier before and after login and decides whether it is reissued, scans the request URLs for a session id (URL-based fixation), and - best effort - replays the pre-login cookie against an authenticated URL on the target to check whether the old identifier is still accepted. The pure analysis (`src/wstg/session.py`: session-cookie detection, reissue rows, URL detection, logged-out heuristic, value masking, HAR reading) is unit-tested; the replay runs against a loopback server. Identifier values are masked so the raw ones stay in the HAR only. The one operation (log in during the browser capture) is shared with every other HAR-using test. The earlier interactive `wstg capture-fixation` command was dropped in favour of this. The login is found from a password field in the request body, including localised names (senha, contraseña, mot de passe, …) and nested-JSON or urlencoded bodies; when no login request can be located it falls back to the first/last value of each session cookie and reports the result as inconclusive (not a failed collection) rather than exiting non-zero, so a non-English or token-based login still yields usable evidence. SESS-03 steps: compare from the login HAR (step 1, auto), privilege-change reissue by hand (step 2, `session-reissue-tests` now just that), AI judge (step 3). The active injection test is not automated; a not-reissued identifier already fails, which covers the common case.
- Value leaks removed while integrating `wstg-har`: CRYP-02 step 1 and CRYP-04 steps 1-2 printed logged-in cookie/URL values from the HAR with jq; they now enumerate the candidate names value-free with `wstg-har cookies`/`urls` and the tester decodes the specific values by hand. CRYP-03 was already switched in part 1. The CRYP-02 prompt test still confirms no HAR value reaches the AI prompt.
- Deferred/next: scripted login automation (declined for now); an optional web-UI trigger if the operation model changes.

### WSTG-ATHZ-01 step 2: directory-traversal probe collected automatically
- Owner request (internal test environment, sensitivity not a concern; a signature-only match is too weak as evidence). New automatic evidence `traversal-probe` (fqdn, full, heavy) runs `wstg-trav` (`src/wstg/traversal.py`, stdlib, reuses the entry-points `fetch`/`cookie_header`/`read_har`). Candidates (a URL with a file-naming parameter: file, path, page, template, include, doc, download, dir, img, url, ...) come from the new manual `traversal-param-list` (tester box), the crawl (`katana-crawl`), and the HAR. Per candidate it sends the original value (baseline) and ~10 traversal/inclusion payloads (../ and ..\ sequences, %2e%2e%2f, double-encoded, ....//, absolute, null byte, trailing dot, php://filter), keeping the other parameters; for each it prints status, size, and - when a known file signature appears (/etc/passwd, win.ini, base64 source) or the answer changed a lot from the baseline - a short body excerpt (saved, not just a boolean), flagged TRAVERSAL. Logged-in cookies from the HAR storage state are used when present. Only the base host is contacted; GET only; no redirects; WSTG_PAUSE applies; exit 4 when nothing answered.
- Step 3 (inclusion that runs): the probe also sends a benign `data://` wrapper that evaluates `31337*31337`; the computed `982007569` flags CODE EXECUTION, the un-evaluated expression flags "included but shown as source". So the local read/exec distinction is automatic.
- Remote file inclusion automated: `wstg-trav` runs a short-lived local callback HTTP server (`Callback`, ThreadingHTTPServer, serves only the benign PHP marker) and sends each parameter a URL pointing at it. A parameter that fetches the URL is flagged SSRF/RFI (the callback recorded the hit and the client IP), and one that also runs the fetched file REMOTE CODE EXECUTION (`982007569` in the response). The callback address is auto-detected from the OS route to the target (`detect_ip`, a UDP socket's local address); `--callback http://IP:PORT` overrides it, `--no-callback` skips it; when there is no route (target only reachable via a proxy) RFI is skipped with a note. Only the target host is contacted directly; the target contacts the callback.
- Log/session poisoning automated: for a parameter that showed it reads a local file, `wstg-trav` seeds the access log with a benign PHP marker (poisoned User-Agent/Referer via `ep.fetch(extra_headers=...)`) and then includes common log paths (apache2/nginx/httpd access and error logs) and, when a PHPSESSID cookie is present, PHP-session file paths, flagging LOG/SESSION POISONING when the marker runs. `--no-log-poison` skips it (it writes a marker into the target's logs). The whole of WSTG-ATHZ-01 step 3 is now automated: the manual `traversal-tests` evidence and its step are removed, leaving candidates → probe → judge (3 steps).
- ATHZ-01 step 2 is now the `input_list`/`collects` box-and-button (like INFO-06 step 3). `traversal-tests` is narrowed to step 3 (file inclusion that runs). Step 4 judges from `traversal-probe` + `traversal-tests`. `inputs` already accepts manual evidence (from INFO-06).
- Tests: `tests/test_traversal.py` (loopback server: real traversal flagged with the passwd excerpt, a validated parameter not flagged, crawl candidates and dedup, only the base host contacted, no answer = failed collection, catalog scope check).

### WSTG-INFO-06: entry point inventory collected automatically
- Owner feedback: the manual draft-and-edit inventory (and the "Save output" button tried before) was too long and unclear. Replaced: the tester only types known paths (optional) in a box on step 3 and presses "Save and collect"; everything else is collected.
- `entry-points` is now automatic evidence (fqdn, full, not heavy) running `wstg-entry` (`src/wstg/entrypoints.py`, stdlib). Paths: every line of the new manual evidence `entry-point-list`, plus up to 100 from `har-browse`, `katana-crawl`, `content-ffuf` (non-404 hits), `default-content`/`admin-paths` (200), robots.txt/sitemap.xml (`metafiles`), and `wayback-urls` (same host and port only). Per path: GET without cookies and GET per logged-in role with the cookies of the storage state saved by `wstg capture` (values never printed), status/type/size/redirect, a login verdict (`yes` when refused or sent to login; `OPEN` when it answers the same without login although the HAR saw it only logged in; `partly`, `no`), query parameter names, and forms (method, action, field names, hidden fields, file uploads). Only the base URL's host is contacted; GET only; no redirects followed; state-changing paths (logout, delete, ...) listed but not requested; WSTG_PAUSE applies; exit 4 when nothing answered. A logged-in request sent to login is noted as a probably expired session.
- `inputs` may now name manual evidence (its files are under items/), so `entry-points` reads the list and the HAR. New step keys `input_list` (manual evidence shown as a text box) and `collects` (automatic evidence queued by the step's "Save and collect" button: `POST .../steps/<n>/collect`, admin + CSRF; saves the text as a new version only when it changed, then queues a forced single-evidence job). The `save_output_to` key and its button were removed.
- INFO-06 steps reduced to four: HAR walkthrough, HAR requests and parameters (`wstg-har entry-points`), the probe with the input box, and the AI judgement. The old jq steps, the manual cookie-less replay, and the manual inventory are gone; earlier step verdicts of INFO-06 refer to the old numbering (reset the test).
- Collection status next to "Save and collect" (owner: "where is the result?"): the step shows the newest job item of the collected evidence (`runner.latest_item`): queued, running, complete (version), or failed/refused with its message and a link to the evidence page. The step's command prints a hint instead of a `cat` error when the latest `entry-points` version is an old hand-made one without `stdout.txt`.
- `wstg-har` fix: HAR files stored as `items/001-anon-....har` were not recognized as anonymous (the store's item number); the role now ignores it.
- Tests: `tests/test_entrypoints.py` (loopback test server: login redirect, OPEN, forms, file upload, skip logout/static/other hosts, no values printed, limit, no answer; catalog scope check; Save and collect route).

### Step comments (stand in for evidence there is nothing to attach)
- Owner request: in some steps there is nothing to capture (WSTG-IDNT-05 step 3: user names are generated by the system, so no variant can be registered). The tester comment lives on the **evidence** (not the step) and has a `collected` flag. Migration `0014_evidence_comments` (one row per (target, evidence): comment, collected, updated date/user; empty comment with collected 0 removes it; drops the old `0013_step_comments`). `targets.evidence_comments` / `set_evidence_comment` / `evidence_comments_visible` (own + parent domain, 10,000 characters max), audit-logged.
- A manual evidence the tester marks **collected** by a comment counts as collected everywhere a version does: `ai_files.collected` adds a synthetic `by_comment` row (unless a real version exists), so the WSTG index evidence count (e.g. 4/4), the manual tab, and the step evidence table all show "by tester comment"; the comment with collected off is just a note.
- WSTG page: under each manual evidence of a step, a "Tester comment" box (admin: textarea + "Mark this evidence collected" checkbox + Save / Remove, open when a comment exists; guest: read-only); the same box is on the evidence page. `POST /t/<owner>/evidence/<eid>/comment` (admin + CSRF, writes to the evidence owner, optional `return` to the WSTG step). Reset keeps comments, like evidence.
- AI prompt: the comment is printed with its evidence (as "no file attached[, marked collected], Tester comment ..."), judged like manual evidence, never a replacement for a failed or missing automatic collection.
- AI import: a "pass" is no longer refused for a missing *manual* evidence the tester marked collected by a comment (`ai_review.commented_evidence`); missing automatic evidence is still refused.
- WSTG-IDNT-05 step 3 operation and step 4 AI task mention the comment for system-generated user names.
- Readable evidence descriptions: a `desctext` Jinja filter (like `optext` for operations) renders a description with each sentence on its own line and a command (a `code` span with a space) on its own line, so a long description is not one wall of text on the manual tab, the WSTG page evidence rows, and the evidence page. The catalog YAML is unchanged; sentence splitting skips text inside backticks. Descriptions are rendered with the target's placeholder values first, so `{fqdn}`/`{base_url}` show the real host (the manual tab and WSTG page do this now, like the evidence page already did).
- Tests: `tests/test_step_comments.py` (role and CSRF, save/show/prompt/remove, reset keeps it, length limit, AI import covers manual evidence only).

### M9: WSTG-CONF-10 subdomain CNAMEs automated, evidence inputs
- Evidence `inputs` (catalog key, auto evidence only): an automatic evidence may read other automatic evidence through `{ev:ID}` in argv, rendered to the folder of the input's newest complete version (resolved, so the recorded argv names the version read), or a nonexistent `latest` path when never collected. `catalog-check` refuses unknown or manual inputs, inputs not readable from the target type, `{ev:ID}` not listed in inputs, cycles, and `direct` with inputs (the jump host has no evidence folder).
- Job ordering: `runner.plan` keeps light-before-full / heavy-last, then a stable topological pass (`catalog.order_by_inputs`) puts each evidence after its inputs in the same job. An evidence already collected is collected again when one of its inputs got a new complete version in the same job (message "collected again: input X was updated in this job"), so a full run that adds subfinder refreshes the CNAME list made from crt.sh alone in light mode.
- `src/wstg/dnscheck.py`, console script `wstg-dns cnames` (stdlib + dig): merges the crt.sh JSON and the subfinder list (wildcards stripped, other domains dropped), looks up CNAME of each name and A/AAAA of each CNAME target with `dig -f` in batch (answers mapped to queries by their question section; unanswered queries retried once). Output keeps the old `name -> target [no address]` format plus `#` lines naming the sources read. Exit 1 when no source is readable, exit 3 (collection failed, retried next run) when a lookup still fails: partial output is never complete. `wstg-dns` listed in `tools.yaml` (install: none); the runner now prepends the interpreter's bin dir to PATH, like `analysis.run`.
- `subdomain-cnames` is now automatic (domain, light, passive, `inputs: [ct-crtsh, subdomains-subfinder]`). CONF-10 steps 1-2 read `cname-check.txt` and, for versions uploaded by hand before this change, `items/*`. A target that already has a manual version is skipped by the collection until it is collected with `--force` (or a refreshed input triggers it).
- Step 3 (first version): a tester-run CLI `wstg takeover-probe` limited to hosts in a valid scope record. Replaced, see below.
- Tests: `tests/test_conf10_cnames.py` (fake dig: merge, dangling, missing/unreadable source, lookup failure; inputs validation; real catalog order; job order, input rendering and re-collect; takeover scope filter, http fallback, expired scope, dry run). No DNS or HTTP request to any real host.
- Step 3 automated at the domain level (owner request: collect `takeover-responses` automatically, contacting only target hosts). New evidence flag `fqdn_targets` (domain, auto, not passive): `{fqdn_target_urls}` in argv becomes `--url <base URL>` for each registered FQDN target of the domain whose own scope record allows it now (`runner.fqdn_target_urls`, which runs `check_command` per target), and `--note` lines for the others; the rest of the command gets the domain's passive check. This is the only exception to "domain targets run passive commands only" (CLAUDE.md updated). `takeover-responses` is now automatic (light, `inputs: [subdomain-cnames]`) and runs `wstg-dns probe`: per target URL, the CNAME from the list (dig when not listed); no CNAME or a dangling CNAME sends no request; otherwise one GET of the base URL, no redirects followed. Exit 3 on a DNS failure, 4 on no answer (retried). Subdomains that are not registered targets are never contacted; to probe one, register it as an FQDN target and collect again. Removed: the `wstg takeover-probe` CLI and `src/wstg/takeover.py`, and the short-lived FQDN evidence `cname-takeover` with CONF-10 step 7 (folders already collected on a host stay on disk, unused).
- Adding an FQDN target does not re-collect `takeover-responses` by itself; collect it again with `--force` (the step says so).

### M9 part 1 delivered: HAR analysis (replacing manual Burp-history checks)
- `src/wstg/har.py`, exposed as the console script `wstg-har` (`[project.scripts]` in `pyproject.toml`): a value-free analyser of the imported `har-browse` HAR files. Views: `xssi` (WSTG-CLNT-13: classifies authenticated JS/JSON responses by Content-Type, nosniff, include shape, and whether the auth cookie is SameSite=None — only then does a cross-site `<script src>` carry it — to decide exploitability from the HAR alone; no data values printed), `cookies` (Set-Cookie attributes per cookie name; a flag counts present only if on every occurrence, so a cookie sometimes set without Secure is flagged MISSING; cross-file attribute changes noted), `urls` (method/scheme/host/path + query parameter names, flagging CREDENTIAL-IN-URL / TOKEN-IN-URL), `cleartext` (plain-HTTP requests carrying a cookie or a credential/token field), `forms` (state-changing requests and whether they carry an anti-CSRF token, by field name or header). `entry-points` (WSTG-INFO-06 step 7, `--host HOST`): draft entry point inventory, one entry per method and path template (ID-like segments become `<id>`/`<uuid>`/`<hex>`/`<token>`), parameter names by location (query, form, multipart, file, json dotted paths, xml element names, x-/auth headers), a login guess (`no` when seen in a HAR whose file name starts with `anon` or sent without cookie/auth header, `likely` when seen only logged in, to confirm with the step 6 replay), and notes (STATE-CHANGING, STATE-CHANGING GET?, FILE UPLOAD, status, roles); static resources and other hosts skipped and counted. No dependency added (stdlib only); deliberately dependency-free rather than Playwright (deferred, see below).
- Prints **no values** — only names, flags, methods, paths, and parameter names — so the rule that keeps HAR values out of the AI prompt holds here too, and auto-run steps that call it stay out of the prompt (their command names a `.har` file). `tests/test_har.py` asserts, across every view, that made-up secret values never appear in the output.
- Allowed in auto-run: `wstg-har` added to `analysis.LOCAL_TOOLS`; `analysis.run` now prepends the running interpreter's bin dir (`sys.executable`'s parent) to `PATH` so the console script is found wherever the app is installed (venv, uv, system).
- Wired into scenarios as auto-run steps that read `{ev:har-browse}/items/*.har`: SESS-02 (`cookies`, authenticated cookie attributes), SESS-04 (`urls`, token in URL), SESS-05 (`forms`, state-changing requests without a CSRF token), ATHN-01 (`cleartext` + `urls` for credentials over HTTP / in a URL), CRYP-03 (`cleartext` replaces a jq step that printed full URLs — now value-free). `ai_task` step references renumbered where a step was inserted.
- Full suite 252 passed. Not run against any host; the HAR views are exercised on synthetic HAR fixtures only.
- Deferred (owner decision pending): headless-browser HAR recording with Playwright + Chromium (adds a dependency and a browser); until then HAR files are captured by the tester in the browser and imported as `har-browse` manual evidence.

### M8 (pulled forward) delivered
- `scripts/setup-kali.sh`: apt base packages, uv, data dirs (`/srv/wstg2/{evidence,db}`), config file and secret key generated once, `uv sync`, `check-config`, `migrate`, first admin, systemd user service `wstg2-web` (restarted on every run, lingering), nginx site rendered from `deploy/nginx/wstg2.conf.template` (port and allow list from the config), `nginx -t` with rollback, smoke test. Options `--no-packages`, `--no-nginx`, `--no-systemd`, `--dry-run`. Rerun after `git pull` to update a Kali host.
- New config key `WSTG_WEB_PORT` (default 8083), read by the setup script only.
- `README.md` with setup, update, configuration, and uninstall steps.
- Checked on WSL: dry run, real run into a scratch directory (`--no-nginx --no-systemd`), rerun keeps config/secret/users, rendered nginx site passes `nginx -t`.
- Checked on Kali (2026-11-07): full run with nginx and the `wstg2-web` user service; smoke test returns 200 on 5083 and 8083.
- Fixed on Kali: smoke test hung (curl without timeout, through the user's proxy) → `--noproxy '*'` and timeouts, progress output, service log on failure; exit 143 on restart counted as normal (`SuccessExitStatus=143`).
- Config, data, service, and nginx names use the `wstg2` prefix so mine.wstg can run on the same host.
- Test tools: `catalog/tools.yaml` (command, apt or npm package); `catalog-check` fails when an automatic evidence command is not listed. `wstg tools-check [--packages apt|npm] [--strict]`. The setup script installs them (apt, retried one by one on failure; npm into `~/.local` through `WSTG_HTTP_PROXY`) and prints the check. User units put `~/.local/bin` on PATH.
- Proxy (from a Kali check: `openssl s_client` timed out behind the proxy): evidence `proxy_args` replace the argv element `{proxy_args}` only when `WSTG_HTTP_PROXY` is set (`{proxy_url}`, `{proxy_hostport}`); the scope check runs without them; credentials in the proxy URL are masked in the recorded command. `direct: true` marks tools that cannot use a proxy (whois, traceroute, nmap, sslscan); their failure message says so.
- Evidence page: a missing tool or refused command creates no version, so the page shows the last job attempt (status and message).
- AI review import (`src/wstg/ai_review.py`, migration 0006 `ai_reviews`): the AI prompt now ends with a `{"wstg_review": ...}` JSON template; the WSTG page has "Import an AI answer" (admin, CSRF). Rules: "-" leaves a step unchanged; a pass is refused when the step's evidence is missing or failed; tester verdicts are kept unless "Overwrite" is ticked; applied verdicts are recorded as `ai:<user>` (shown as an "AI" chip); each import is stored with per-step outcome and reason, shown under each step.
- Load control as in cld_owasp_wstg: `WSTG_PAUSE` (seconds, 0..60) adds `pause_args` (nikto `-Pause N`, ffuf `-p N -t 1`, katana `-delay N -c 1 -p 1`); without it nikto runs at full speed and ffuf at ffuf's default threads with `-rate 50`. nikto has `-maxtime 235m` and a 4-hour timeout; `incomplete_if` marks a run cut short by `-maxtime` as failed (cld_owasp_wstg used `-maxtime 30m` and kept partial results; here a partial result is never complete). Tools run one at a time.
- WSTG-INFO-05 reworked (9 steps): machines read every collected page and script and the AI review sorts the hits. katana-crawl keeps every response (`-sr -srd {out}/responses`, no extra requests); gitleaks (`detect --no-git --redact`, new in tools.yaml, allowed in auto-run as a file scanner only) finds secrets in the top page and scripts, in the crawl, and in the HAR response bodies (extracted with perl JSON::PP); grep keeps internal hosts, private addresses, and developer notes; a script endpoint list; AI tasks triage each output. HAR-derived output stays out of the AI prompt. The browser review is reduced to screens missing from the HAR and DOM built by JavaScript.
- Fixed: commands read manual evidence at `{ev:ID}/*.har`, but manual files are stored under `items/`; every HAR command (CRYP-02/03/04, INFO-05/06/07/08) now reads `{ev:har-browse}/items/*.har`, and catalog-check refuses manual evidence paths outside `items/`.
- Per-evidence collection: *Collect* / *Collect again* on each automatic evidence row and on the evidence page (`wstg collect --evidence ID [--force]`); migration 0009 adds `jobs.evidence_id` and `jobs.force`; the job's mode is the evidence's level; heavy evidence asks for confirmation.
- Failed collections: the evidence page shows the newest failed version right away (command, jump host, exit code, duration, message, last 200 lines of stdout/stderr, link to all files); the job table links failed and stopped items to their version ("log"), and the evidence list links "failed" to that block.
- WSTG index: evidence column per test (collected/total, complete / partial / none, missing IDs on hover, "prompt saved") and totals. *Save AI prompts* (and `wstg ai-prompts`) take `evidence` (complete = default, any, all) and `existing` (skip = default, overwrite).
- WSTG page *Reset test* (admin, confirm): removes the test's step verdicts and imported AI reviews (audit `test.reset` with counts); evidence, findings, and `_ai` files are kept.
- Duplicate findings: `catalog/finding_kinds.yaml` (27 kinds, each with a subject format); scenarios list theirs (`finding_kinds:`). Migration 0008 adds `findings.kind` / `subject` with a unique index per target (subject normalized: lower case, single spaces), so the same problem is one finding across tests; the finding form has kind and subject and links to the existing finding on a duplicate. AI answers give kind, subject, and `same_as` (an existing finding id); a proposal is not created when same_as, kind+subject, or (no kind) the title on the test matches. The AI chat prompt lists the test's findings (with #id, kind, subject); prompt files for an agent list all findings of the target.
- AI files and findings (`src/wstg/ai_files.py`): prompts saved to `<evidence>/<target>/_ai/prompts/WSTG-*.md` (WSTG page *Save AI prompt*, WSTG index *Save all AI prompts*, `wstg ai-prompts`), with the evidence folder paths and the answer path for an agent, and `_ai/README.md` with the agent's instructions. `_ai/answers/WSTG-*.json` are imported in bulk (WSTG index *Import AI answers*, `wstg ai-import`); an answer identical to the last import is skipped. The review JSON has `findings` (title, steps, summary, impact, reproduction, CVSS vector, rationale; an invalid vector is dropped with a note); the WSTG page lists them with *Create finding*, and import can create them all; created by `ai:<user>`, never twice per title and test. The step/prompt building moved from the WSTG page route to `ai_files.steps_for` / `build_prompt` so the CLI uses the same code.
- Manual work reduced (survey of all 13 scenarios):
  - `auto_run: true` (`src/wstg/analysis.py`): 36 analysis commands that only read collected evidence (grep, jq, sed, perl, `openssl x509`...) run by the tool when the WSTG page opens; the output is shown under the step and goes into the AI prompt. `catalog-check` refuses programs outside a local-only allowlist (no curl, dig, loops). Cached per target in `<evidence>/<target>/.analysis/`, keyed by the command and the evidence versions; 30 s timeout, 256 KB cap. Commands that wait for manual evidence (HAR) say so.
  - AI prompt: HAR files are summarized without values (method, URL with parameter names, status, type, body field names, cookie names, Set-Cookie flags); outputs of auto-run commands that read HAR files stay out of the prompt.
  - New automatic evidence: `tls-versions-curl` (CRYP-01 step 6, one curl with `--next` per TLS version, replaces the shell loop) and `session-token-samples` (ten anonymous responses; CRYP-04 step 2 predictability, judged by the AI).
  - CRYP-02 step 2 and CRYP-04 step 3: a perl decoder reports name, encoding, decoded length, block multiple, readable share, and repeated 16-byte blocks (ECB) of anonymous cookies and hidden fields, without values. Logged-in values from the HAR are still decoded by hand (operation).
  - AI tasks that draft what the tester used to write: INFO-04 step 6 (purpose of hosts and ports), INFO-06 step 7 (entry point inventory; now drafted by the auto-run `wstg-har entry-points`, the tester copies it into the `entry-points` evidence, adds crawl/archive/form-only rows and the step 6 replay result, and the AI checks it for gaps), INFO-07 step 5 (flow map), INFO-10 step 6 (architecture). The tester checks the draft and saves it as the manual evidence.
  - Still manual, on purpose: search engine dorks (INFO-01; scraping breaks the search engines' terms), browser walkthroughs and HAR capture, Wappalyzer, logged-in page source review, padding oracle probes and padbuster (CRYP-02, needs agreement on request counts), crypto design review (CRYP-04), external all-port scan, other TLS ports, and commands that chain results of earlier steps into requests to the target (robots/sitemap paths, hidden paths, source maps, vhost ports).
- Scenario steps can have `ai_task`: the step is judged by the AI review (the task goes into the AI prompt as "YOUR TASK for this step"; the page says so). WSTG-INFO-02 now judges version disclosure (steps 1 to 3) and known CVEs (step 4, AI task, replaces the NVD curl lookup) separately, with separate findings; WSTG-INFO-08 has an AI task step for framework/CMS CVEs.
- Stop on load: the running row of a job has **Stop** (migration 0007 `jobs.stop_seq`; the worker checks every 2 s, kills that command, local or on the jump host, records it as cancelled with a failed version, and goes on with the next item); the job-wide button is now **Stop job** (with a confirm). Stopped evidence is retried on the next Collect.
- CLI reads `~/.config/wstg2/wstg2.env` when `WSTG_CONFIG` is unset (found on Kali: `tools-check --remote` failed with "WSTG_EVIDENCE_ROOT is not set").
- Jump host (`WSTG_DIRECT_SSH`, key auth, `BatchMode`, strict host keys): `direct` evidence (whois, traceroute, nmap, sslscan) runs there over SSH in a `mktemp` folder with `timeout`; output files come back with tar (safe extraction), the folder is removed, cancel/timeout kill the remote process. `wstg tools-check --remote`. New `dns-rdap` evidence (RDAP over HTTPS through the proxy) in INFO-01 step 1.

- Collection order and long jobs: evidence has an optional `est` (rough expected seconds); a Collect run is planned shortest-`est` first (heavy = slow, light = quick when `est` is unset), with `inputs` dependencies still winning, so quick evidence finishes early and the long scans run last in the background worker while the rest of the run and other work continue. `est` must not exceed `timeout` (catalog-check). `MAX_TIMEOUT` raised to 12 h; `backup-ffuf` est 33000, timeout 36000 (about nine hours under WSTG_PAUSE=1, which used to always fail at the old 4 h cap). `est` set on the long evidence (content-/vhost-/backup-ffuf, katana, ports, entry-points, subdomain-cnames, tls-testssl, traversal-probe).

### Automation-coverage gaps (owner request, 2026-12-01): compared against a real manual engagement

The owner compared a past manual engagement (covered INFO/CONF/CRYP/ATHN/ATHZ) and this
tool's output (22 findings, mostly automatic). SESS/INPV/ERRH/CRYP/BUSL/CLNT were never done
manually, so those were audited against the catalog directly. Findings of the analysis:

- The manual recon categories (INFO/CONF) depend heavily on `ai_task` judgement and on manual
  search-engine dorks; "press Collect" alone does not create those findings. Most checks exist.
- SESS/INPV/ERRH/CRYP/BUSL/CLNT are already well automated: every active step has a self-driving
  probe (now batched into **Active probes**), and session fixation (`session-reissue`), timeouts,
  and localStorage/sessionStorage are already auto-collected. The real risk there is operational:
  whole injection/client classes read `-` when the Active-probes batch or the per-test AI judge
  was not run, not because the target is clean.

Genuine feature gaps to close, in order (no new WSTG ids - the index mirrors WSTG v4.2, so each
lands as a step on an existing test; placement choices noted for the owner):

1. **Email-authentication / domain-protection (SPF, DMARC, DKIM).** Not collected/judged today;
   `dns-records` already fetches the domain TXT (so SPF is there) but nothing reads it, and `_dmarc`
   is never queried. Plan: extend `dns-records` to also query `_dmarc.{domain} TXT`; add a
   deterministic auto step to **WSTG-INFO-01** (domain OSINT/DNS posture, already consumes
   `dns-records`) that reports the SPF policy (`-all`/`~all`/none), the DMARC policy (`p=reject`/
   `quarantine`/`none`/missing), and notes DKIM stays manual (selector unknown). New finding_kind
   `email-auth-weak`. (Chosen home: WSTG has no dedicated email test; INFO-01 gathers the domain's
   DNS and is the least-wrong slot.)
2. **Defence-in-depth response headers.** Only HSTS (CONF-07) and context-specific headers
   (X-Frame-Options in CLNT-09, nosniff/CSP in INPV-01/CLNT-13) are judged; `Referrer-Policy`,
   `Permissions-Policy`, `X-Content-Type-Options` as a standalone control, and CSP-as-hardening have
   no holistic check. Plan: add an auto step to **WSTG-CONF-07** ("Check additional response
   hardening headers") reading `http-root-https`, reporting presence of CSP / X-Frame-Options /
   X-Content-Type-Options / Referrer-Policy / Permissions-Policy, as a low-severity hardening finding.
   New finding_kind `security-headers-missing`. (Chosen home: CONF-07 is the response-header
   hardening test; the new step has its own verdict and does not change the HSTS verdict.)
3. **CLNT-12: logout does not clear client storage.** localStorage/sessionStorage are inventoried at
   login but there is no check that logout clears them. Plan: compare the storage state of the login
   capture with a post-logout snapshot (tie to the logout capture used by SESS-06) and flag storage
   that survives logout. Needs a post-logout storage snapshot; assess whether the existing logout
   capture already saves `storage_state` before building.

Deferred / intentionally manual: search-engine dork automation (Google/Bing ToS + CAPTCHA; expand
passive sources - theHarvester/wayback - instead), DKIM selector discovery, IndexedDB inventory
(low value), INPV-10 mail-header injection pack (rare), SESS-01 predictability (overlaps the CRYP-04
auto check; cross-reference instead of a manual step). Operational follow-up (not code): confirm the
Active-probes batch + per-test AI judge actually ran for a target before reading zero-finding classes
as clean.

### Anonymized AI prompts for a cloud AI (owner request, 2026-12-01): delivered

The owner runs the AI judgement on an external service (antigravity), which is costly
(~2000 JPY for ~90 tests) and on a personal account. They want to hand the prompts to a
cloud AI without exposing the target's identity. The raw prompts under `_ai/prompts/` are
unchanged; a new layer produces an anonymized copy.

- `src/wstg/anonymize.py`: a replacement `Mapping` (real <-> placeholder) with `apply`
  (anonymize) and `reverse` (restore). Auto sources: the target's registrable domain
  (`example-target.test`, which also covers every host under it), each e-mail domain in the
  prompts, each public IPv4 by /24 prefix (host octet kept, doc ranges/loopback skipped),
  the organization name from the domain's RDAP/WHOIS (`org_names_from_evidence`), plus the
  evidence-root path (`/evidence`, so no host layout/user name leaks). Manual extra terms come
  from `_ai/anon-extra.txt` and the `--extra`/form field. Domain replacement has a right-side
  boundary so `example.com` does not match inside `example.community`.
- `ai_files.anonymized_zip` refreshes the raw prompts, builds and saves the map to
  `_ai/anon-map.json` (mode 0600, never in the zip), and returns a zip of the anonymized
  `WSTG-*.md` (host-local evidence-folder footer stripped) plus `README-for-AI.md` (an AI
  instruction sheet: keep placeholders, judge from the prompt text only, return the
  `{"wstg_review": {...}}` JSON files). `deanonymize_answers` restores real values in
  `_ai/answers/WSTG-*.json` before `ai-import`.
- Web (WSTG index, AI-in-bulk box): "Download anonymized ZIP" (with evidence filter + extra
  terms) and "De-anonymize answers" buttons. CLI: `wstg ai-anonymize` / `wstg ai-deanonymize`.
- Flow: Download ZIP -> hand to the cloud AI -> drop its JSON answers into `_ai/answers/` ->
  De-anonymize -> Import. Tests in `tests/test_anonymize.py` (map round-trip, boundary, IP
  prefixes, org extraction, 0600 map, zip hides identifiers, web + de-anon round-trip).
- Residual (documented to the owner): free-text identifiers not in the auto set (a cert CN,
  an internal host name, a second brand domain) are only removed via the extra-terms list;
  a personal-name e-mail local part is not masked. DKIM selectors stay manual.
- Verified against a real anonymized zip (92 prompts): the brand word in asset paths / page
  titles / og:title (`/GenericFiles/<Brand>_Responsive/`, `<title><Brand></title>`) is NOT
  caught, because the auto org-name match is the full registrant string, not the bare brand
  token. Add the bare brand to extra terms when handing a zip to an untrusted cloud AI.

### Agent evidence bundle for a sanctioned AI (owner request, 2026-12-01): delivered
The owner's AI-diagnosis path is an enterprise Gemini covered by a DPA (company-sanctioned),
with a file sandbox that unzips and reads files. For that path, identity anonymization is
unnecessary and, worse, the anonymized prompts truncate evidence (a self-contained prompt is
size-bounded), which left many tests at "-" for want of the full tool output. A second export
hands the AI the raw prompts AND the evidence folders they reference.
- `ai_files.agent_bundle_zip`: refreshes the raw prompts, and for each included test writes
  `prompts/WSTG-*.md` (host footer dropped, evidence-root path neutralized to `/evidence`, an
  in-zip footer pointing at `evidence/<id>/`) plus the referenced evidence version folders
  under `evidence/<id>/...` (per-file and total size caps). `README-for-AI.md` tells the AI to
  open `evidence/<id>/` where an excerpt was cut, and that identifiers are real. No map, no
  de-anonymize step: answers import directly.
- Secrets: cookie/token values are KEPT by default because the session-fixation and integrity
  tests (SESS-01/02/03, BUSL-03) are judged on them. `--scrub` / a web checkbox applies
  `anonymize.scrub_secrets` (best-effort redaction of Set-Cookie/Cookie/Authorization values
  and e-mail local parts in raw-text evidence), at the cost of those tests' coverage.
- Web (AI-in-bulk box): "Build evidence bundle" (evidence filter + scrub checkbox). The build
  runs in the background (`bundle_run.py`: `wstg ai-bundle` as a detached process, state in
  `_ai/.bundle/`, the zip written atomically to `_ai/<target>-ai-bundle.zip`), so a large build
  (HAR files) does not hold the request open or hit nginx's proxy timeout; the index shows
  building / ready (download) / failed, reload to refresh. CLI: `wstg ai-bundle TARGET
  [--evidence] [--scrub] [--out]` (streams each entry to the out file atomically). Tests in
  `tests/test_anonymize.py` (raw identifiers kept, evidence shipped, in-zip footer, no host path
  leak; scrub redacts only secrets; atomic write; background start -> ready status; web
  build + download).
- First-pass result (this zip, 92 tests, judged in-session): 16 fail / 28 pass / 48 "-", 26
  findings of which only 2 net-new (CLNT-09 clickjacking, CONF-07 defence-in-depth headers) -
  the rest duplicate the tool's auto findings. The 48 "-" are largely truncation / uncollected
  manual steps; the bundle targets the truncation half.

### Vertex AI automated review for a sanctioned Gemini (owner request, 2026-12-01): delivered
Trying the bundle in the Gemini chat exposed the chat path's limits: the enterprise guard
first refused it until `README-for-AI.md` led with an authorization + defensive-review framing
(it judges already-collected evidence offline, sends nothing, and the payloads it sees are the
authorized tool's own records); then a single turn over all 92 tests stalled, so the README now
tells the AI to work in ~5-prompt batches and stop, and the tester drives it with "next". That
loop is ~18 rounds and manual. The owner has Vertex AI (same DPA), but handing the flagship
model all 92 prompts cost ~2300 JPY. So the automated path trades the chat loop for one API
call per test, on a cheap model by default.
- `ai_vertex.py` / `wstg ai-run TARGET`: for each test the bundle would include, `build_request`
  makes the same prompt (host paths neutralized) plus the full referenced evidence as request
  parts (text files inline, images as bytes, same size caps; `--scrub` redacts secrets in both
  the prompt excerpts and the attached files). `run()` calls Gemini, validates the answer with
  `ai_review.parse`, and writes `_ai/answers/WSTG-*.json` (invalid -> `*.json.raw` + error, never
  clobbering a good answer); a test whose answer exists is skipped unless `--overwrite`. Then
  `wstg ai-import` as usual (no de-anonymize). Resumable and idempotent.
- Cost control: `estimate()` / `--estimate` counts input tokens per test via the model's
  count_tokens, without sending, and shows a cost when `WSTG_VERTEX_INPUT/OUTPUT_PRICE` are set;
  `wstg ai-run` prints the estimate and asks to confirm before sending (`-y` / `--estimate` skip
  the two ends). `--model` / `WSTG_VERTEX_MODEL` picks the model (default `gemini-2.5-flash`, a
  low-cost tier); `--evidence` and `--limit` bound the run. Cost is driven by input tokens and
  model price, not request count.
- Config (`WSTG_VERTEX_PROJECT/LOCATION/MODEL`, optional `_INPUT_PRICE/_OUTPUT_PRICE/CURRENCY`),
  auth by Google ADC. Dependency `google-genai` added; `VertexClient` wraps it behind a
  (count_tokens, generate) seam imported lazily, so tests inject a fake and the SDK is not needed
  to run them. Tests: `tests/test_ai_vertex.py` (prompt + full evidence parts, identity kept,
  host path neutralized; scrub; estimate counts without sending; price-based cost; run writes and
  skips existing, `--overwrite` redoes; invalid answer -> `.raw` + error).
- Proxy (found on the owner's Kali): behind a corporate Squid, the SDK's env-proxy code path
  (httpx reading http_proxy/https_proxy) got a 503 ProxyError on CONNECT, while the very same
  proxy returned Google's real response when passed explicitly. So `VertexClient` now always
  sets the proxy itself with `trust_env=False` (via `HttpOptions(client_args=...)`):
  `proxy_client_args` uses `WSTG_VERTEX_PROXY` when set, else the environment proxy passed
  explicitly, and `direct`/`none`/`off` to ignore the environment proxy. CLI wraps the first
  call so an auth/proxy/permission failure prints one clean line, not a traceback.
- Model + payload (found on the owner's Kali): `models.list()` returns the publisher catalog, not
  what a project/region actually serves, so a listed id can still 404; the owner's models are the
  3.x/4.x generation and are served from `location=global`. With a valid (global, gemini-3.x-flash)
  pair the call stopped 404ing but then stalled while uploading the request body through the Squid
  proxy, because `--estimate` was sending every test's full evidence just to count tokens. Fixes:
  `estimate()` is now LOCAL (a ~4-chars-per-token approximation, no API call, no upload, no
  credentials - `--estimate` is an offline preflight); per-request evidence is capped far below
  the bundle (`REQUEST_MAX_FILE` 1.5 MB / `REQUEST_MAX_TOTAL` 3 MB, big HARs skipped - the prompt
  carries their summary); and the client has a request timeout (`WSTG_VERTEX_TIMEOUT`, default
  180 s) so a stalled upload fails per test instead of hanging.
- Follow-up fix: `--estimate` still hung, this time *before* any network - building each test's
  prompt re-ran that step's `auto_run` analysis command live (`analysis.run`, up to 30 s each ×
  ~92 tests). An estimate needs no fresh analysis: `analysis.run(..., cached_only=True)` now
  returns a `pending` placeholder instead of executing when there is no cached result, threaded
  through `ai_files.steps_for`/`build_prompt` and `ai_vertex.build_request` as `run_auto`.
  `estimate()` builds with `run_auto=False` (cache-only, truly offline/instant); the real `run()`
  keeps `run_auto=True` so the prompt carries fresh analysis output as the WSTG page does.
- Second follow-up fix: the estimate still stalled, now inside `prompt.har_summary`, which
  `json.loads`-es the whole HAR - and the estimate did this for every test referencing the
  same `har-browse` capture (~dozens re-parsing one large HAR). `_har_lines(path)` now caches
  the distinct-request lines per file version (path + mtime + size), so a prompt built across
  many tests parses each HAR once; `HAR_MAX_BYTES` (64 MB) skips a capture too large to parse
  inline. `har_summary` keeps the per-prompt `budget` truncation over the cached lines. This
  speeds the WSTG page and ai-bundle too, not just ai-run.
- First real end-to-end run on Kali (`--limit 3`, through the Squid proxy) succeeded: the
  estimate+cost line prints, the proxy carries multi-hundred-KB uploads, and valid answers are
  written (APIT-01 26k in / 331 out; ATHN-02 364k in / 404 out). One test failed with a
  server-side `504 DEADLINE_EXCEEDED` while a larger test in the same run succeeded - a
  transient backend-deadline error. Fix: `run()` now retries a transient failure
  (429/5xx/deadline/unavailable/overload/dropped connection) with a short backoff,
  `WSTG_VERTEX_RETRIES` times (default 2); a non-transient error (400/403) is not retried.
- Not yet done on Kali (needs real creds + the real evidence): an actual Vertex call end to end,
  the real token/cost figures on a cheap model vs the flagship, and whether Flash-tier judgement
  is close enough to the chat result (2 net-new findings) to be worth it.

### Anonymized evidence bundle for an AI not cleared for the target's identity (owner request, 2026-12-02): delivered
Vertex AI (Gemini) hit its safety guard on the evidence, and the per-run cost was high. The
test environment holds no real user data, so the owner decided that replacing the IP
addresses and the company name is enough to hand the evidence to another AI agent.
- `wstg ai-bundle TARGET --anonymize [--extra TERM]`: the agent bundle (prompts + referenced
  evidence folders) with identifiers replaced in the prompts, the evidence files AND the file
  names (`ai_files.anon_bundle_items`). The map is built from the target domain, the brand label
  (first label of the domain as a bare word, `brand=True`), the RDAP/WHOIS organization name,
  `_ai/anon-extra.txt` / `--extra` terms, and every e-mail domain, IPv4 /24 prefix and IPv6
  address found in any text file of the bundle (`anonymize.scan`, so the scan does not need the
  files joined in memory). Non-text files (images, archives) cannot be rewritten and are left
  out and listed. The map is saved to `_ai/anon-map.json`; `ai-deanonymize` + `ai-import` are
  unchanged.
- `Mapping.apply` is now single-pass (private-use tokens first, placeholders last), so one
  entry can no longer rewrite another entry's placeholder.
- Known limits: identifiers inside base64/compressed content (HAR `encoding: base64` bodies)
  are not seen; a company name written another way (Japanese name, abbreviation) needs a line
  in `_ai/anon-extra.txt`. Check the zip with a grep for the real names before handing it over.
- Not yet done on Kali: build the anonymized bundle from the real evidence and review it.

### Anonymized bundle from the web; prompt-only buttons removed (owner request, 2026-12-03): delivered
The owner found that the two prompt-only paths (*Save AI prompts*, *Download anonymized ZIP*)
do not produce good findings, because the prompt excerpts cut the evidence.
- WSTG index, AI-in-bulk box: one form, *Build evidence bundle*, with an *Anonymize* checkbox
  and the extra-terms box. The box shows `_ai/anon-extra.txt` and an anonymized build saves it
  back (`ai_files.extra_text` / `save_extra`), so the terms reach the background
  `wstg ai-bundle --anonymize` through the file, not the command line. `bundle_run` records
  `anonymize` in its state; the status line and the download name (`-ai-anon-bundle.zip`) show it.
- *Save AI prompts* and *Download anonymized ZIP* are no longer on the page. Their CLI commands
  (`wstg ai-prompts`, `wstg ai-anonymize`) and web endpoints are kept; *De-anonymize answers*
  stays for the anonymized bundle.
- The anonymized instruction sheets (`README-for-AI.md` of `ai-bundle --anonymize` and of
  `ai-anonymize`) open with a "Confidentiality: no training, no memory" section
  (`ai_files.NO_RETENTION`): no training use, nothing saved to memory or carried to other
  conversations, nothing sent to other services, stop if it cannot comply. It states the
  condition; the service's own retention/training settings still have to be set by the tester.
- Tests: `tests/test_anonymize.py::test_web_anonymized_bundle_build_and_download`.

### Evidence bundle: HAR included, small prompts, one-run option (owner request, 2026-12-03): delivered
A review of the first real anonymized bundle (92 tests) showed three problems: no `*.har` was
in the zip (a capture is over the 5 MB per-file cap), the HAR summary in the prompts was empty
(the 60,000-character prompt budget was used up by earlier excerpts), and the prompts were
5.8 MB together, mostly the same error page and crawl list quoted again and again.
- `har.slim`: a slimmed HAR for the bundle. Requests stay whole; response status, headers and
  cookies stay; text bodies (HTML, JSON, XML, plain) are decoded from base64, kept once per
  distinct body and cut at 20,000 characters; scripts, styles and images are replaced by a size
  note; one entry per line. The bundle always ships this copy (retrying with a smaller body cap
  when it is still over the per-file cap), so the anonymizer also sees what was base64 before.
- Prompts in the bundle list each evidence's files (name, size) instead of quoting them
  (`prompt.build(excerpts=False)`, `build_prompt(listed=True)`), keep the tool's command output,
  and point to one shared `findings-recorded.md`. The prompt saved on the host and the
  `ai-run` / `ai-anonymize` prompts are unchanged (they still quote).
- `--batch N` (web: "The AI works" radio, remembered from the last build): the README tells the
  AI to do N tests and wait for "next" (default 5), or with 0 to do every test in one run,
  skipping tests that already have an answer file. The README also has a "Read efficiently"
  section and asks for each problem to be reported once, in the best-fitting test.
- Token use: prompt caching is done by the AI agent's own client, not by the bundle; what the
  bundle controls is how much the AI has to read, which is what this change reduces.
- Done on Kali (2026-12-03): the rebuilt bundle holds the HARs (0.3-2.0 MB each) and its prompts
  are 1.0 MB together (5.8 MB before).

### Upload AI answers from the web (owner request, 2026-12-03): delivered
The answers of a bundle review come back as files on another machine; the page had no way to
bring them in. *Upload answers* (WSTG index, AI-in-bulk box) takes `WSTG-XXXX-NN.json` files
or a zip of them and saves them to `_ai/answers/` (`ai_files.save_uploaded_answers`: only that
file-name form, base name only, JSON objects only, 2 MB per file, an existing file replaced).
Then *De-anonymize answers* (after an anonymized bundle) and *Import AI answers* as before.

### Anonymization leaks found by the first full review of the bundle (2026-12-03): delivered
An AI agent reviewed all 92 tests of the anonymized bundle (19 new findings proposed) and
reported where real identifiers survived. Fixed in `anonymize.py`:
- An IPv4 address written with hyphens (a cloud reverse-DNS name, `ec2-a-b-c-d...`) is replaced
  like the dotted form, and restored by `reverse`.
- Four dotted numbers that are a version in their context (`Chrome/131.0.0.0`,
  `plugin-1.4.3.1-min.js`, `version 9.2.17.1`) are no longer taken for an address, so component
  versions stay readable (`_ipv4_addresses`).
- `Mapping.apply_deep` (used for the bundle's evidence files): PEM blocks are emptied (a
  certificate holds the target's names inside base64 DER), and a base64 value that decodes to
  text holding a real value (the origin in a CAPTCHA widget URL) is decoded, replaced and
  encoded again.
- Still the tester's job, through `_ai/anon-extra.txt`: names of third-party services the site
  uses (chat vendor host, storage bucket), analytics and CAPTCHA site IDs, payment merchant
  IDs. Numbers in SVG path data can still look like an address.
### Tool fixes from the same review (2026-12-03): delivered
- `wstg-inject` and `wstg-ssrf` now print a per-payload transcript under each parameter
  (baseline and every payload with its status, body length, timing and the signal that did or
  did not match), so a "clean" or "SUSPECTED" verdict is auditable offline instead of a bare
  label (`Finding.trace`, `_resp`/`_shape`, `_blen`).
- `wstg-inject` names every parameter skipped over `--max` ("not probed" is not "clean");
  before, the count was shown but not which ones.
- The SSRF classifier no longer flags a reflected payload: the sent URL (raw and URL-encoded)
  is removed from the body before matching, so `computeMetadata` inside the GCP metadata URL
  is not a false hit (`_without_payload`).
- The browser probes (DOM-XSS, resource-manipulation, clickjacking, all through
  `domxss._pages_from_katana`) skip static assets (.js/.css/images/fonts/media) and put
  parameterised pages first, so a small `--max` keeps the pages worth driving instead of
  filling with static files.
- A prompt that lists evidence files now points at the unindexed files the bundle ships -
  katana-crawl's `responses/` (the saved HTTP responses) and a capture's `dom-*.jsonl` -
  instead of naming only the short index files (`prompt._extra_dirs`).

### Remaining review items (2026-12-03): resolved or closed
- Transient public-service failures: `ct-crtsh` and `wayback-urls` now `curl --fail --retry 3
  --retry-delay 3 --retry-all-errors`, so a 502/503 is retried and a persistent one is recorded
  as a failed (resumable) collection instead of an error page stored as certificates/URLs. The
  runner already marks a non-zero exit failed; the test proves a local 503 is never stored
  complete (`test_runner.test_curl_fail_retry_records_a_5xx_as_failed`).
- Soft-404 on login enumeration: `auth-pages` now fetches a `_soft404-baseline.html` from a
  path that cannot exist, so a step (or the AI judge reading the evidence) can tell the site's
  catch-all 200 page from a real login/registration page instead of treating every 200 as a hit.
- Checked and already handled, no code change: the `race`/`limit`/`misuse` probes already print a
  per-request transcript (status/size/body-hash and the defence signal per request), so their
  verdicts are auditable - the earlier note was wrong. A capture that reaches the production
  `www` host while the target is `wwwtest` is already reported: `capture.record_session` lists
  the out-of-scope hosts it contacted and notes the count in the evidence caption.
### Re-collect from the web, ignoring the skip (2026-12-04): delivered
The bulk auto-collect run skips evidence that already has a complete version, so after a probe
is fixed there was no one-click way to re-run a whole tier from the web (only per-evidence
"collect again" or a CLI `--evidence ID --force` loop). The Automatic evidence tab now has a
"Collect again, including what is already collected" checkbox next to the run buttons; it sets
`force` on the bulk job (`runner.enqueue` no longer forces it off for the mode runs), so every
evidence of the chosen tier is collected again and the earlier versions are kept. Used to re-run
the Active probes tier after this session's probe fixes. Tests in `test_runner.py` and
`test_web_targets.py`.

### Wire the ATHN/IDNT steps to the soft-404 baseline (2026-12-04): delivered
New `wstg-authpages` (auto-run local tool, reads files only, in `analysis.LOCAL_TOOLS`): `lines
EVDIR` prints the auth-pages `stdout.txt` lines of real pages (drops 404/000, the baseline probe,
and - on a site that soft-404s with 200 - lines whose status and size match the baseline); `files
EVDIR [NAME ...]` prints the page bodies that differ from `_soft404-baseline.html` (SequenceMatcher
ratio < 0.95). When the baseline is a genuine 404, or absent (old evidence), it falls back to the
previous "drop 404/000 / keep every body" behaviour. All 13 ATHN/IDNT/ATHZ/INPV/SESS steps that
read `auth-pages` now go through it (`{ev:auth-pages}/stdout.txt` -> `wstg-authpages lines ...`,
`{ev:auth-pages}/pages` -> `$(wstg-authpages files ...)`), so the site's catch-all 200 page is no
longer reported as a login/registration form. Tests: `tests/test_authpages.py`, catalog guards in
`tests/test_catalog.py`.

### Dynamic pages are never cached, so a redeploy shows at once (2026-12-04): delivered
After a deploy the Collect form kept looking unchanged even though the new template (each radio /
checkbox / button on its own line, inline `display:block`, no CSS override) was live in the served
HTML - the browser was showing a cached copy of the page. The app set security headers but no
`Cache-Control` on its HTML responses, so the browser was free to reuse a stale page (and an
authenticated security tool leaving pages in the cache is exactly what WSTG-ATHN-06 flags). The
`after_request` hook now adds `Cache-Control: no-store` to every `text/html` response (via
`setdefault`, so the evidence-file download keeps its own `private, max-age=3600` and static assets
keep theirs). Next deploy is seen on the next load without a hard refresh. Test: `test_web.py`
`test_security_headers` now asserts `Cache-Control: no-store` on an HTML page.

### Stale active / mutating probes can join "Collect stale again" with agreement (2026-12-04): delivered
When the only stale evidence is an active probe (e.g. `dom-xss-tests` after a new `har-browse`
capture), the web had no single button to collect it: `Collect stale again` ran only the recon
stale set (`stale_plan` with `agreed=False`), so the probe was shown under "Left out: ... collect
it with the owner's agreement" and had to be re-collected one at a time from the Active-probes
table. The CLI already supported it (`collect --stale --agree`, `enqueue_stale(agreed=...)`); only
the UI was missing. The stale form now carries an owner-agreement checkbox (like the main Active
probes run): the page computes the agreed plan too (`stale_plan(..., agreed=True)`) and offers the
agreement-only extras (`redo_extra`) behind the box, listing them; ticking it passes `agree=1` so
`auto_collect_stale` calls `enqueue_stale(agreed=True)` and the stale active/mutating probes join
the one job. Unticked, they stay left out (the handler flashes the reason). `redo_notes` now come
from the agreed plan, so the only "Left out" lines left are genuine blocks (e.g. an after-capture
not ready). Tools-tab probe results (forge/limit/busl3/timing) are unchanged - they are produced
by the Tools tab, not the worker, and are re-run from there. Test: `test_web_targets.py`
`test_stale_active_probe_joins_the_run_only_with_agreement` (offered behind the box, refused
without it, queued with it).

### DOM-XSS probe keeps one browser open for the whole run (2026-12-04): delivered
`dom-xss-tests` (`wstg-domxss`) was killed at the 1200 s timeout (exit -15) part-way through 49
targets (reached 35/49). The probe drives five payloads into each target in a headless browser,
and `_drive` launched and tore down a fresh chromium **per payload** - ~245 browser start-ups for
this target, which is most of the wall clock. Added `domxss._browser_session(proxy, state)`: one
chromium/context/page kept open for the whole run, reused across every load; the `_INIT` init
script resets the `window.__wstgdom` marker on each navigation, so one page isolates loads just as
well as a fresh context. `run()` uses the pooled session for the default driver and leaves an
injected test driver untouched (`drive is _drive` check); a launch failure reports the error per
load (verdict stays unknown, exit 4) instead of crashing. `_sync_playwright()` is a seam a fake
browser replaces. Also declared `requests: 300` on `dom-xss-tests` so `paused_timeout` grows the
limit under `--pause` like the other active probes. Tests: `test_domxss.py`
`test_default_driver_reuses_one_browser_for_every_load` (5 targets x 5 payloads -> one launch, 25
loads, one teardown) and `test_browser_session_reports_error_when_playwright_missing`. The other
headless-browser probes (htmli `--confirm`, cres, clickjack, pmsg/xssi confirm) still launch per
load; fold them into `_browser_session` if they time out too.

### Injection packs declare their request budget so the timeout fits WSTG_PAUSE (2026-12-04): delivered
`sqli-tests` was killed at the 900 s timeout (exit -15) part-way through 60 candidates under
`--pause 1`: the sqli pack sends 16 requests per candidate (error + boolean + time), so ~960
requests one at a time with a 1 s pause need ~1500 s - more than the fixed 900 s. The runner
already scales a timeout by the pause (`catalog.paused_timeout` → `requests x (pause + 1)`), but
only when the evidence declares `requests`, and the inject packs declared none. Added a
`requests` count (MAX_PARAMS 60 x the pack's requests-per-candidate) to every `wstg-inject --pack`
auto evidence: sqli 960, code 840, cmd 780, xpath 600, ldap 480, ssti 420, crlf 300, ssi 120. At
`--pause 1` sqli-tests now gets 1920 s (was a fixed 900 s); at pause 0 the fixed timeout is
unchanged (no pause, ~290 s of requests fits 900 s). Test: `test_catalog.py`
`test_injection_packs_declare_requests_so_the_timeout_scales_with_pause`.

### Raw-socket probes go through the proxy with CONNECT (2026-12-04): delivered
`raw-request-tests` (`wstg-raw`) and `host-header-tests` (`wstg-host`) send malformed/forged
bytes over a **raw socket** (http.client would normalise them away), and a raw socket does not
honour `http_proxy`/`https_proxy`. On a target reachable only through `WSTG_HTTP_PROXY` (the
urllib/curl probes use it automatically) every raw connect timed out ("canonical: connect: timed
out"), so the collections failed although they had worked when direct egress was allowed. Added
`rawreq._connect(host, port, tls, timeout, proxy)`: with a proxy it opens an HTTP **CONNECT**
tunnel (the only way raw bytes survive a proxy - a forwarding proxy would re-parse and normalise
them, defeating the probe; Basic `Proxy-Authorization` when the URL carries credentials), then
does the TLS handshake to the real host over the tunnel. `wstg-raw`, `wstg-host` and `wstg-ws`
(the WebSocket handshake, also a raw socket) gained a `--proxy` option, wired from the catalog as
`proxy_args: [--proxy, "{proxy_url}"]`; `hostinj` and `ws` reuse `_connect`. `wstg-ws` binds the
proxy into its injectable `_handshake` with `functools.partial`, so the test seam is unchanged.
Also fixed a correctness bug surfaced by the same failure: `hostinj.probe_path` returned **clean**
(a pass to the judge) even when every forged variant failed to connect; it now returns **info**
("no variant answered") so a path that never reached the server is not read as clean, and the run
reports exit 4 (failed) when nothing answered. Tests: `test_rawreq.py` (CONNECT tunnel + refused
CONNECT), `test_hostinj.py` (all-timeout is not clean), catalog guards unchanged.

### Active probe with nothing to probe is a clean pass, not a failed collection (2026-12-04): delivered
`client-redirect-tests` was recorded as **failed** on a target whose crawl had no
redirect-controlling parameter: the catalog collects the self-driving probes with `--all`, and
with zero discovered candidates `set(range(1, 0 + 1))` is empty, so the probe fell into the
"give --request N or --all" usage branch and returned exit 2 (not in the evidence's
`ok_exit_codes`, so failed). But "the crawl was read and had no input to probe" is a complete,
clean result, not a usage error. Every self-discovering probe now returns exit 0 with a
`# nothing to probe ...` verdict when `--all` finds no candidate, so the collection is recorded
complete: `openredir`, `ssrf`, `inject`, `errh`, `xxe`, `hostinj`, `rawreq`, `busl`, `busl3`,
`cres`, `clickjack`, `domxss`, `pmsg_confirm`, `xssi_confirm`, `reflect`, `forge`. The
agree-gate and out-of-range checks are unchanged (they only follow a non-empty `chosen`). `ws`
(WebSocket) also now treats "no ws(s):// endpoint on the site" as a clean pass (exit 0,
WSTG-CLNT-10 N/A) instead of exit 4 - a site with no WebSocket has nothing to test, and
`websocket-tests` was being marked failed for it. The exit-4 "nothing was read at all" probes
(`cors`, `htmli`, `cssi`, `flash`, `pmsg`) keep their precondition semantics. Test: `test_openredir.py`
`test_all_with_no_redirect_input_is_a_clean_pass`.

### Context caching for `wstg ai-run` (owner request, 2026-12-02): delivered
A full run cost about USD 27 for one target, because many tests each sent the same big
evidence (har-browse, katana-crawl) at the full input price. The owner chose context caching
over a lower attachment cap or a batch run.
- `ai_vertex.plan_cache`: chooses the caches by the tokens they save. A test can read any
  cache whose evidence is a subset of its own big shared evidence (>= `CACHE_MIN_TOKENS` approx
  tokens, used by two tests or more) and sends the rest inline. Candidates are the tests' own
  sets, the overlaps of two sets and each single evidence; greedily the one that saves most is
  added (upload once at full price, each read at `CACHE_READ_RATIO`). The first version grouped
  by the exact set, and the first real estimate (78 tests) showed 11 caches with six near-copies
  of the ~680k-token crawl (4.6M tokens uploaded); the common part is now uploaded once.
- `build_request(first=...)` puts the group's evidence first; `_evidence_blocks` builds the
  parts of an evidence from its version only (memoized per run), so every test of a group has
  a byte-identical prefix. The per-request size cap is applied in that same order.
- `run` sends the tests group by group: creates the cache at the group's first test, sends
  the prompt + the test's own evidence with `cached_content`, deletes the cache after the
  group's last test (and in a `finally`, so an interrupted run leaves none). A cache that
  cannot be created, or a cached request failing with a cache error (expired, not found), is
  sent inline instead; a group retries creation at most once.
- Cost: `_cost` bills cached tokens at `WSTG_VERTEX_CACHED_PRICE` (default 10% of the input
  price) and each cache creation once at the input price. `--estimate` shows the cost with and
  without the cache. Cache storage (per token-hour) is not in the estimate; it is small because
  a cache lives only for its group.
- Config: `WSTG_VERTEX_CACHE` (default on), `WSTG_VERTEX_CACHED_PRICE`, `WSTG_VERTEX_CACHE_TTL`.
- Tests: `tests/test_ai_vertex.py` (grouping, identical prefix, cached run, inline fallbacks,
  cache deletion, estimate).
- First real run (8 tests, 2026-12-02): the cache was created and read (5 tests, 986k cached
  tokens each), all 8 answers valid. Real tokens were 1.45x the local estimate, so
  `approx_tokens` now uses ~2.75 chars/token instead of 4; reported output tokens now include
  thinking tokens. A request with the crawl is ~1.02M real tokens, close to a 1M-token limit.
- Not yet done on Kali (needs real creds): confirm the real `cached_content_token_count`, that
  cache creation is billed at the input price as assumed, and the model's minimum cache size.

### hidden-params keeps what it found when time runs out (2026-12-07): delivered
On the real target the collection timed out after 3600 s and every result was lost: Arjun got
all 25 endpoints in one call, and with WSTG_PAUSE=1 (one request per second, ~100 requests an
endpoint) that cannot finish in an hour; the output was read only at the end. `wstg-arjun` now
runs Arjun on one endpoint at a time (most promising first), rewrites hidden-params.json after
each, and keeps to `--budget` seconds (default 3300, under the catalog's 3600 s timeout): the
endpoints there was no time for are listed in `not_tried` with the reason, and a failing
endpoint is recorded with its error instead of ending the run. Tests: `tests/test_arjun.py`
(budget cut, per-endpoint failure).

### Findings export as CSV (owner request, 2026-12-08): delivered
Findings tab > "Export CSV" (`/t/<target>/findings.csv`, guest can read it): WSTG ID, CVSS base score
(empty when not rated), Status, Title, Summary, Impact, Reproduction steps, in the list order (highest CVSS
first), UTF-8 with a BOM, newlines kept inside quoted cells, for Google Sheets (File > Import) or
Excel. A cell starting with = + @ (or "-" not followed by a space) gets a leading ' so the
spreadsheet does not run text quoted from the target as a formula (`findings.to_csv`). Test:
`tests/test_findings.py`.

### A Nuclei run says what it did not test (owner report, 2026-12-08): delivered
A real run ended with 0 matches and an empty results.jsonl shown as "0 bytes", while its log said
605 of 12,248 requests ended in an error and 258 templates had a runtime error (not run). The run now
passes `-elog /work/errors.jsonl`; `nuclei.log_stats` reads the log's last stats line, the templates
loaded / with a runtime error and "Scan completed"; `error_summary` counts the error log by kind
(timeout, refused, reset, DNS, TLS, redirects), by message with URLs / addresses / numbers taken out
and by template. Stored with the version: errors-summary.txt, errors.jsonl, `meta.run_stats`, the
version summary ("0 hits; 605 request errors; 258 templates not run") and the results file captioned
"no match: Nuclei found nothing". The report warnings (Scanners > Nuclei, job message) say that an
errored request was not tested and is never a pass, that templates with a runtime error need a
templates update, and when the log has no "Scan completed" line. Tests: `tests/test_nuclei.py`.

### Active probes again with the ZAP results, in one job (owner request, 2026-12-08): delivered
The probes that read zap-report count as stale once a newer report is stored (or when they were
collected before zap-report was their input), so `wstg collect TARGET --stale --from zap-report
--agree --run` already ran them in one job. Scanners > ZAP now shows, under the report, the
collected probes that can use it ("Collect again with the ZAP results (N)", the owner-agreement box
required, `--from zap-report` so other stale evidence is left alone; resumable like every stale
job) and the ones never collected (the Active probes run collects them). `wstg zap-import-report`
prints the command. Test: `test_zap_page_offers_the_probes_again_with_the_zap_results`.

### hidden-params resumes after an interrupted run (owner request, 2026-12-08): delivered
A worker restart during wstg-arjun marked the job interrupted and the recovery removed its temp
folder, so the endpoints already done were lost and the next collection started over. The catalog
argv now passes the collection's `{resume}` folder (`--resume`, kept between runs, removed once a
version is stored complete, removed on a tag switch): after each endpoint Arjun finished,
`arjun-resume.json` keeps the done endpoints, Arjun's JSON and log lines; the next run skips them
and writes them into its own hidden-params.json. The kept results are used only when the base URL,
the endpoint list and max / rate / pause / threads are the same (`_key`); an endpoint where Arjun
failed is not kept, so it is tried again. Tests: `tests/test_arjun.py` (go on from the next
endpoint, other settings start over, failed endpoint retried, catalog wiring).

### cloud-storage-urls survives malformed URLs (2026-12-07): delivered
On a real target `wstg-cloud find` stopped with "ValueError: Invalid IPv6 URL": minified script
held a `https://[` fragment that `urlsplit` refuses. `cloudstore.parse` now treats text that is
no valid URL as not a storage URL (and the skipped-host message no longer parses it). Test:
`tests/test_cloud_find.py::test_find_skips_malformed_urls`.

### Duplicate findings: kind-less guard + finding-dups cleanup (owner request, 2026-12-12): delivered
A finding with a kind is unique by (kind, subject); a kind-less finding was not checked, so the
same issue proposed again without a kind — or the same title proposed under a different WSTG test,
which `ai_review.match_finding` only dedupes within one test — was created twice (seen as duplicate
rows in a Strix briefing's finding list). `findings._check_key` now also refuses a kind-less finding
whose normalized title (`normalize_title`) matches another finding of the target (`find_by_title`),
raising `FindingError(existing=id)` that the AI import and the web form already handle. To clean up
the duplicates that already exist, added `findings.delete` (audited, finding_tags cascade),
`duplicate_groups` (findings sharing a title, kinded first then oldest) and `remove_duplicates`
(keeps one per title — the kinded one if there is exactly one, else the oldest — deletes the
kind-less copies, merging their tags onto the keeper first; a group with two or more kinded findings
is left for a human). CLI `wstg finding-dups TARGET [--remove] [--dry-run]` lists the groups and does
the removal. No web delete button (CLI only, by owner choice). The Strix briefing also collapses
exact duplicates in its own display (`strixbrief._unique_findings`: one line per normalized title,
preferring the copy that has a kind), so a legacy duplicate still in the store does not show twice;
it stays read-only (the permanent removal is `finding-dups`). Tests: `tests/test_finding_dups.py`
(delete, groups, remove, tag merge, CLI), `tests/test_strixbrief.py` (duplicates collapse) and the
updated kind-less case in `tests/test_finding_keys.py`.

Strix briefing, login added by hand: the `README.md` written by `wstg strix-brief` now has an
"Adding a login by hand" section (`strixbrief._login_guide`): make a private 0600 copy of
`instruction.md` outside `_ai/strix/` (strix-brief rewrites that folder), append a
`## Test account` block (login page, username, password, rules: keep the session, do not change or
lock out the account), and run Strix with `--instruction-file` on that copy (Strix takes
`--instruction` or `--instruction-file`, not both). It warns that the values go to Strix's LLM, are
not touched by `--scrub`/`--anonymize` (an anonymized brief gets the login page as a path only), and
that CAPTCHA/MFA usually defeats an automated login. The Authentication and greybox Credentials
sections of the briefing point to it instead of the old `--instruction "creds: user:pass"` hint.
The tool itself never takes or writes credentials. Test: `tests/test_strixbrief.py`.

### Open items carried forward
- Tags (T1): a Tools-tab probe that is still running when the tag is switched stores its result under the new tag (only collection jobs block the switch); stop running probes before switching. A tag cannot be renamed or deleted yet. The Tools-tab pages show the last run of a probe whatever tag it ran under.
- Compare (T3/cross-target): across two targets the findings are matched by kind+subject (or title); a finding with no kind on one side and a kind on the other will not match. The step-verdict and status computation uses the catalogue's step count; both targets must be the same type. The amount measure is generic (lines, files, result words); a per-tool count (URLs of a crawl, open ports, ffuf hits) can be added where the generic one is not telling enough. The comparison is per target: an FQDN target does not include its domain target's evidence (compare the domain target, which has its own tags). The AI model is known only for `wstg ai-run`; for uploaded answers the warning asks the tester to check. Answers written by ai-run before this change have no model recorded.
- Blocked (T2): blocks are seen only where the answer is visible - the tool's own senders (`entrypoints.fetch`, `replay.send`) and stored output that holds headers or bodies. Not seen yet: tools that print status codes only (ffuf JSON, nmap), the raw-socket senders (`rawreq`, `hostinj`, `ws`), `openredir._fetch`, `cryp._request`, and the headless-browser probes unless the page text is stored. Check the signatures against the real block pages of the lab once it is behind the CDN, and extend. A test whose steps rest on blocked evidence stays `started` (no "blocked" verdict); T3 shows it as blocked in the comparison.
- Tags: before the lab is put behind the CDN, check with the owner whether the lab can be reset between the two runs (state-changing probes run twice).
- Check on Kali: katana `-sr -srd` (store responses) and the responses folder layout; gitleaks package and `detect --no-git --redact --report-format json` output fields (RuleID, File, StartLine, Match); the jump host (Ubuntu 24.04) with real whois/traceroute/nmap/sslscan; RDAP for the target's TLD; the proxy options of each tool (openssl, testssl, whatweb, nikto, ffuf, katana, subfinder, wafw00f) behind the real proxy; Kali package names in `catalog/tools.yaml` (katana, padbuster, theharvester); browser clipboard paste into the capture box, the worker with real tools against a lab target (tool options such as katana `-ct`), backup.
- M1 is complete (all 94 scenarios). Remaining catalog work is refinement against real lab targets, not new categories.
- Check on Kali: the new light probes against a lab target — `error-probes` (does `%c0%ae%c0%ae/` reach the server cleanly), `cors-probe` (CORS headers on `/` and `/api`), `graphql-introspection` (endpoints and the introspection response), `host-header-probe` (reflection) — and the many manual injection/logic commands.
- Check on Kali: the ATHN `login-http` and `alt-auth-endpoints` curl `--next` chains against a lab target, and the manual-step commands (force browsing, cache-header loop, enumeration curl).
- Check on Kali: the CONF evidence against a lab target (content-ffuf and backup-ffuf run time, Nikto JSON layout read by `jq '.. | objects | select(has("msg"))'`).
- M9 part 1 done: HAR analysis (`wstg-har`, cookies/urls/cleartext/forms) replaces the manual Burp-history checks on SESS-02/04/05, ATHN-01, CRYP-03. Check on Kali: the `wstg-har` console script is on PATH after `uv sync`, and the views against a real browser-exported HAR of a lab target.
- M9 part 2 done: `wstg capture` records a browsing session as a HAR with a headful Chromium. Check on Kali: `playwright install --with-deps chromium` succeeds, a GUI browser opens on the Kali desktop (or VNC), the HAR + storage state are saved as `har-browse`, and the out-of-scope host report against a lab target.
- Backup frequency is the owner's decision; `--backup-timer` installs a daily one only when asked. Evidence is copied with rsync (versions never change).
- Login rate limiting is not implemented yet (consider in M8, or rely on nginx `limit_req`).
- Session cookie is not `Secure` while the tool runs on plain HTTP (8083). Turn it on when moving to TLS on 443.
- UI title is provisional ("WSTG Runner").

## Architecture

### Storage split
- **SQLite** (outside the repo): users, targets, scope records, per-step verdicts, findings, evidence index (relative path, SHA-256, collected date, version), jobs.
- **Evidence files** (outside the repo): `<evidence_dir>/<target>/<evidence_id>/<version>/...`
  - Each collection or edit creates a new version folder. Originals are never overwritten.
  - A version folder is written to a temp path and renamed when complete.
- **Catalog** (in the repo, YAML, English):
  - `catalog/evidence/*.yaml`: evidence definitions. ID, target type (`domain` / `fqdn`), `auto` / `manual`, level (`light` / `full`), command, output files, load note.
  - `catalog/wstg/WSTG-*.yaml`: per-WSTG scenario. Overview, pass/fail criteria, steps (summary, command or concrete operation, referenced evidence IDs).
  - Evidence is defined once and referenced by several WSTG scenarios. This replaces the predecessor's commands embedded in step text.

### WSTG status
- `-`: no step verdict and no evidence
- `started`: at least one step verdict or evidence
- `fail`: at least one step is `fail`
- `pass`: every step is judged as `pass` or `no need`, with at least one `pass`
- `no need`: every step is `no need`
- Step verdicts are `pass`, `fail`, or `no need` (migration `0012_step_no_need`): `no need` marks a step that does not apply to this target (e.g. an optional PoC confirmation), so an overall pass/fail can be reached without that step passing. The tester can still override the whole-test status (see the tester-annotations section).

### Runtime
- Flask app on 127.0.0.1, behind nginx on **HTTP port 8083** with `allow 192.168.0.0/16; deny all;`.
  - Later, when the tool is opened to everyone: DNS name, TLS certificate, port 443.
- A separate worker process runs queued jobs (automatic evidence) from a SQLite table.
- Both run as systemd user services on Kali.

### Scope
- Each target has a **scope record**: allowed hosts and ports, authorization reference, validity period.
- Every command is checked against the scope before it runs. Out of scope or expired → refused.
- Domain targets run passive commands only (DNS, whois, CT logs, search engines).

### Traffic capture (replacing the Burp history checks)
- No Burp dependency. Use Python HTTP libraries and curl.
  - Unauthenticated crawl and per-request checks (headers, cookies, methods, redirects, error pages): Python HTTP client + curl.
  - Login flows and JavaScript-heavy pages: a headless browser driven from Python, recording a HAR.
  - Manual browsing by the tester: HAR exported from the browser and imported (manual evidence), parsed automatically.
- ngrep only sees plaintext HTTP, so it is not used for HTTPS targets.
- Details are settled in M9.

### Origin-direct run (owner request, 2026-12-05): T4b delivered

The owner wanted a run that reaches the origin server directly, around the WAF/CDN, to check that
the origin refuses connections that do not come through the CDN (a common misconfiguration after a
CDN is added). Built as the one resolve seam the earlier note proposed, not per-probe flags:

- `src/wstg/resolve.py` - parses a curl-style `host:port:ip` override and patches
  `socket.getaddrinfo` once (`install_from_env` from `WSTG_RESOLVE`), so every Python sender
  (urllib/`entrypoints.fetch`, `http.client`, raw sockets) connects to the origin IP while the
  URL, the `Host` header and the TLS SNI stay the host name - only name resolution changes. The
  `wstg` package installs it on import **only when `WSTG_RESOLVE` is set**, so just the per-job
  subprocess (which inherits the variable) is affected, never the long-lived web or worker process.
- Authorization: a new scope field `scopes.origin_ips` lists the IPs allowed for an origin-direct
  run (FQDN targets only; validated as IP literals, set in Settings or `update_scope`). A tag
  carries `tags.origin` (`ip` or `ip:port`); `tags.set_origin` refuses an IP not in `origin_ips`.
- The runner (`Runner.origin_resolve`) builds the `host:port:ip` from the selected tag's origin
  and the scope's base port, re-checks the IP against `origin_ips` (a job is **refused** if it was
  de-authorized after the tag was set), puts it in the child env as `WSTG_RESOLVE`, records it on
  the job (`jobs.resolve`) and each version (`meta.json` "resolve"). Passive, `fqdn_targets` and
  jump-host (`direct`) evidence are left on normal DNS.
- Surfaced: `wstg tag-origin TARGET NAME [IP[:PORT]|--clear]`, an Origin IP column + form on the
  Tags page, and an "origin-direct" chip in the Compare conditions header and Markdown export. The
  Compare origin-exposure section still flags origin addresses that leak.

External binaries that resolve the name themselves (curl, ffuf, nikto) are not covered by the
getaddrinfo patch; give them `--resolve host:port:ip` from `WSTG_RESOLVE` where it matters. Tests:
`tests/test_resolve.py` (parse/entry/parse_origin, install rewrites only the named host, a loopback
server proving the connection goes to the override IP while `Host` stays the FQDN, scope
authorization, and the runner setting + recording `WSTG_RESOLVE`).

## Milestones

| # | Scope | Reuse from |
|---|---|---|
| **M0 Skeleton** | uv project (`src/` layout), Flask app factory, config file outside the repo (refuse to start if evidence/DB resolve inside the repo), SQLite schema with migrations, admin/guest login, CSRF, pytest, CLI (`uv run wstg ...`) | mine.wstg config/users |
| **M1 Catalog** | Import the WSTG v4.2 index (97 tests), catalog schema and validation, translate and split `criteria.yaml` into evidence definitions and scenarios. Start with INFO/CONF/CRYP; translate the rest alongside later milestones | cld_owasp_wstg matrix |
| **M2 Targets and main page** | Target selector with `+`, domain/FQDN parent link, scope records, four tabs, WSTG index (status, link to WSTG page, link to OWASP page) | mine.wstg projects |
| **M3 WSTG page** | Overview, criteria, per-step verdict / reset / command, evidence display and edit (new version, collected date), FQDN reads parent domain evidence | — |
| **M4 Manual evidence** | Fixed evidence ID with multiple images / files / text; paste and drop capture | mine.wstg capture.js, manual.py |
| **M5 Automatic evidence** | Collect button, full/light modes, skip completed evidence (resume), scope check, progress view, proxy setting, load notes | cld_owasp_wstg run_target, mine.wstg runner |
| **M6 Findings** | List, detail/create, status and dates, CVSS 3.1 calculation (severity computed, not stored) | cld_owasp_wstg cvss31.py, findings.py |
| **M7 AI prompt** | Copy criteria, step verdicts, and evidence excerpts to the clipboard | cld_owasp_wstg prompt |
| **M8 Deployment** | `setup-kali.sh`, nginx config (8083), systemd units, backup | mine.wstg setup-kali.sh |
| **M9 More automation** | Traffic capture (see above) to reduce manual evidence | — |

M0–M3 give a minimal tool where tests can be viewed and judged. M4–M6 make it usable for real tests.

## Decisions

| Topic | Decision |
|---|---|
| Web framework | Flask |
| Evidence location | Outside the repository |
| nginx | HTTP on 8083 for now; TLS on 443 when opened to everyone |
| Evidence edits | Keep the original; each edit is a new version |
| Burp history | Replace with Python HTTP client, curl, headless browser HAR, HAR import |
| Scope records | Required; every command is checked |
| Catalog format | YAML (PyYAML, the only new dependency). Evidence commands are argv lists (no shell); analysis commands shown to the tester may use a shell and refer to collected evidence as `{ev:ID}` |
| Host names (config, data, service, nginx site) | `wstg2` prefix (`~/.config/wstg2/wstg2.env`, `/srv/wstg2`, `wstg2-web`, `wstg2.conf`) so the predecessor mine.wstg (`wstg`) can run on the same Kali host |

- WSTG-SESS-02 cookie-attribute judgement automated end to end: `wstg-har cookies` now, after listing every Set-Cookie, prints a "session / authentication cookies (attribute verdict)" section that identifies the session/auth cookies (HttpOnly or a session-like name) and flags each weakness from the login HAR - no Secure, no HttpOnly, no SameSite, SameSite=None, Domain set (sent to subdomains), Path=/ (site-wide). SESS-02 step 3 changed from a manual review to this automated verdict (the step 2 command already produces it); the manual cookie-attr-tests is now only a fallback for a cookie the HAR did not capture (token/Bearer login, or an unwalked flow). No new capture is needed - it reuses har-browse.
- WSTG-SESS-04 step 4 (Referer / local-session storage / error-page exposure) automated from the login capture: new `wstg-har expose {ev:har-browse}/items/*` reads both the HAR files and the Playwright storage-state JSON saved alongside them by `wstg capture`. It tracks the real session/auth cookie values (from request Cookie and Set-Cookie) and reports three leaks with the value masked - REFERER-LEAK (a session token rides the Referer to an external third-party host), STORAGE-TOKEN (the token, or a JWT-shaped value, kept in localStorage/sessionStorage), ERROR-ECHO (the token echoed in a >=400 response body). The manual `session-exposure-tests` step is demoted to a fallback for malformed-input errors the capture did not trigger; the `ai_task` now judges steps 1-5. Deliberately triggering errors stays manual, noted in the output. No new capture is needed - it reuses har-browse (HAR + storage state).
- Broader HAR automation sweep: three more manual steps judged from the login capture, each value-free and masked. `wstg-har cache` (WSTG-ATHN-06 step 2) prints, per authenticated HTML page in the HAR, whether it sets Cache-Control no-store or is CACHEABLE (positive max-age / no no-store), replacing the per-URL curl loop; the manual step is now a fallback for a sensitive page the browse did not visit. `wstg-har frame` (WSTG-CLNT-09 step 2) checks X-Frame-Options / CSP frame-ancestors on every HTML document, including the authenticated pages the existing root-only check cannot see, and marks each "framing denied" or FRAMEABLE; the PoC stays manual, only to confirm a FRAMEABLE state-changing page. `wstg-har storage` (WSTG-CLNT-12 step 2) inventories the localStorage the storage state saved and flags any token/credential kept client-side; sessionStorage, IndexedDB, and logout-clearing stay manual. Shared helpers added to har.py: _is_html, _authed, _html_pages (distinct 200 HTML documents, skips a storage-state file in the glob), _cache_verdict. All three reuse har-browse (HAR + storage state); no new capture.
- WSTG-SESS-04 step 5 (deliberately triggered errors) automated: new auto evidence `session-error-probes` (level full, input har-browse) runs `wstg-sess --errors` (`src/wstg/sesserror.py`). It replays the logged-in HAR request templates on the base host with the captured session (storage-state cookie, else the HAR's last Cookie; Authorization / CSRF headers kept): a scalar parameter as an array, all parameters dropped, an oversized value, an invalid percent-encoding, a broken JSON body for JSON requests, and one missing path. Each response is checked for the session/bearer token echoed back (ERROR-ECHO) and for stack traces / debug output (DEBUG-OUTPUT: Python, Java, .NET, PHP, Node, Rails, SQL errors, server variables); values masked. Login and state-changing paths and static files are skipped; at most 20 templates per role. `entrypoints.fetch` gained optional `data` / `method`. The manual `session-exposure-tests` remains only for flows not in the capture. Open item: `.venv/bin/pytest` has a stale shebang (old checkout path); `uv run python -m pytest` works, `uv sync --reinstall` should fix it.
- WSTG-SESS-04 step 6 (judge) no longer needs manual evidence: the manual `session-exposure-tests` is removed (steps 1-5 now cover URL, Referer, storage, and error-page exposure automatically; a flow missing from the capture is fixed by capturing again and re-collecting `session-error-probes`). The judge step reads katana-crawl, http-404, har-browse, and session-error-probes, and fails on TOKEN-IN-URL / ERROR-ECHO / REFERER-LEAK / STORAGE-TOKEN. AI prompt: the output of a step command that is one `wstg-har` view (no pipe or chaining) is now included, since every view masks values (before, `wstg-har urls` output was left out, so the AI could not see step 2). Fixed a leak: a Playwright storage-state JSON in har-browse was pasted raw into the prompt (cookie and localStorage values); it is now summarized without values (`prompt.storage_summary`: cookie names and flags, localStorage keys with masked values, token-like keys flagged). The AI agent instructions (`ai_files`) also forbid reading `storage-state*.json`. Evidence a target already holds under `session-exposure-tests` stays on disk but is no longer shown.
- WSTG-SESS-05 (CSRF) judged from the capture, without sending a forged request (owner: the test asks whether CSRF is likely, so passive evidence the AI can judge is enough). New `wstg-har csrf {ev:har-browse}/items/*` (auto-run, local only) reads the HAR and storage state and prints, per state-changing request (POST/PUT/PATCH/DELETE, and a GET whose path looks state-changing) and path template: anti-CSRF token present, whether a cross-site form could send it without a CORS preflight (method, content type, custom headers), the SameSite of its session cookies (Set-Cookie in the HAR, else the storage state), whether the browser sent Origin, and whether the response's CORS allows a credentialed cross-site call. Verdicts: CSRF-LIKELY (finding candidate), TOKEN (sent, verification not tested), PREFLIGHT, MITIGATED (SameSite Lax/Strict), NOT-APPLICABLE (no cookie auth). Names only, never values; the output goes into the AI prompt. The manual `csrf-tests` evidence and the two manual replay/PoC steps are removed; pass/fail criteria are rewritten for the capture-based judgement. `wstg-har forms` stays but is no longer used by a scenario.
- WSTG-SESS-06 (logout) automated from a dedicated logout capture: `uv run wstg capture <fqdn> --role logout` (log in, open one page, log out). New auto evidence `logout-replay` (level light, input har-browse) runs `wstg-sess --logout` (`src/wstg/sesslogout.py`): finds the logout (a logout-like path, else the first response that clears a session cookie; `session.logout_index`), the session cookie sent just before it, whether the logout response clears it in the browser (`session.cleared_names`), whether the storage state still holds it, then replays the pre-logout cookie against up to three authenticated GET pages seen before the logout, each compared with the same page without a cookie (at most six GETs): "still accepted" [FAIL] / "rejected" [GOOD] / public page / inconclusive. Values masked. Step 2 reuses `wstg-har cache` for the back-button check. The manual `logout-tests` evidence is removed. The main walk in har-browse is now recorded without logging out, so the checks that need a live session keep one; session-error-probes and entry-points (and traversal-probe through `read_har`) leave out the `logout` role and warn when another capture logs out.
- Evidence page of an automatic evidence with `inputs` shows a "Depends on" table: each input evidence with a link (to its owner target's page), kind, newest version and date or "not collected", "newest collection failed", and the file names it holds now (so a missing capture such as the logout HAR is visible). A failed collection's log section names the inputs with links. `wstg-sess` messages for missing input now start with "input missing:" and name the evidence (har-browse) and the capture to add.
- Logout detection widened after a real logout capture was not recognised: the logout URL is matched on path and query (`?action=logout`) and includes common non-English words (sair, salir, cerrar sesion, deconnexion, abmelden, ...); session cookies per HAR are found by name, an auth-like name, or HttpOnly in any Set-Cookie (`session.session_names`; load-balancer and analytics cookies excluded); for the dedicated `logout` role a last fallback finds the point where the session cookie value stops being sent. The whole pre-logout cookie jar is replayed. When no logout is found, the output lists per HAR the cookie names sent, the session-like ones, cookies cleared, and the last requests to the host (paths and parameter names), so the logout URL can be spotted; the request cookie list falls back to the Cookie header.
- WSTG-SESS-07 (session timeout) automated with dedicated captures: new auto evidence `session-timeout` (level full, heavy, up to ~4 h, mostly waiting) runs `wstg-sess --timeout` (`src/wstg/sesstimeout.py`). Idle: the `timeout` capture's session is checked right away (idle since the capture's last request) and then after ever longer idle waits (5, 10, 15, 20, 30, 45, 60 min; every request resets the idle timer), so the first rejection bounds the idle timeout ("between 10 min and 15 min"); none within the run is LONG. Absolute (optional): the `timeout-active` capture's session is kept busy every 5 min until rejected or the run ends, counted from its login. Each check is one authenticated GET compared with the same page without a cookie (`sesslogout.judge`); a server that accepts the cookie after its own Max-Age/Expires is flagged. Values masked; stdout is line-buffered so progress shows during the run. The `logout`/`timeout*` roles are left out by session-error-probes, entry-points, traversal-probe, and session-reissue (`session.DEDICATED_ROLE_RE`), so they never reset the measured timer. The manual `timeout-tests` evidence is removed.
- Evidence page of an automatic evidence shows two copyable shell commands (run from the project directory on the tool's host): "Run it by hand" - the evidence command with placeholders, input folders ({ev:ID} -> the newest version folder), and WSTG_PAUSE filled in, with `uv run` for the project's own `wstg-*` tools (only when it writes no files under {out}; proxy passwords masked; prints only, stores nothing), and "Collect it from the shell" - `uv run wstg collect TARGET --evidence ID --force --run`, which stores a new version like the Collect button.
- The descriptions of `session-timeout` and `logout-replay` now separate the manual prerequisite ("Before collecting (by hand, stored in the manual evidence har-browse): run `wstg capture ... --role timeout|logout` ...") from what the automatic collection does, after the owner asked why a page that tells the tester to run `wstg capture` is an automatic evidence.
- Automatic evidence that needs a manual browser capture is separated from the bulk run (owner: it depends on manual evidence, so a Light/Full run only fails it). New catalog key `after_capture: login | logout | timeout` (auto only, har-browse must be an input; `catalog.CAPTURE_KINDS` maps each to its `wstg capture --role user|logout|timeout`), set on session-reissue, session-error-probes (login), logout-replay (logout), and session-timeout (timeout). `runner.plan` leaves them out of Light/Full; `runner.capture_status` says whether the newest har-browse version holds that capture (by HAR role), and `enqueue` refuses a single collection until it does ("waiting for a logout capture: run `uv run wstg capture ... --role logout`"). The Automatic evidence tab lists them in their own "Collected after a manual capture" table (capture command, ready/waiting, Collect enabled only when ready); their evidence page shows a "Needs a manual capture first" box; `wstg capture` prints the `wstg collect ... --evidence ID --force --run` lines its new capture makes ready.
- The dedicated captures are their own manual evidence (owner request): `har-logout` (`wstg capture --role logout`, input of logout-replay) and `har-timeout` (`--role timeout` / `timeout-active`, input of session-timeout); `har-browse` keeps only the main walk. `capture.evidence_for_role` picks the evidence; `catalog.CAPTURE_KINDS` now maps each `after_capture` kind to (capture evidence, role), and readiness is judged on that evidence. Captures already stored in har-browse under those roles are still left out by the other checks, but logout-replay and session-timeout read only the new evidence, so record those captures again. Fixed: the "Collected after a manual capture" table had also been inserted into the page head block of the Automatic evidence tab.
- WSTG-SESS-08 (session puzzling) reduced to information gathering from the main capture for the AI judgement (owner request; no request is sent). New `wstg-har flows {ev:har-browse}/items/*` (auto-run) prints a timeline of the account flows walked during the capture (login, verification, password reset, password change, registration, logout; by URL or a password body field): per step the method, path template, status, redirect target, body field names, cookie names sent, and which cookies the response set, changed, or cleared, plus the next pages opened after each step. Names only, never values. The har-browse capture guidance now asks to walk each account flow once. The manual `session-puzzling-tests` evidence is removed; the AI task judges from the timeline and answers "-" when no multi-step flow was captured.
- WSTG-SESS-09 (session hijacking) partly automated from existing evidence, no new request: step 2 `wstg-har cookies` on the main capture (Secure, HttpOnly, SameSite, persistent Max-Age/Expires), step 3 the summary lines of WSTG-SESS-07's `session-timeout` (how long a stolen token stays usable, accepted after its own expiry). Reusing the token from another browser/network and concurrent-login handling stay a manual, optional step (`hijacking-tests`, own test accounts only); the AI task judges from steps 1-3 when it is missing and states that device/network binding and concurrent logins were not checked.
- WSTG-INPV-01 (reflected XSS) automated as a basic-defence check (owner: no advanced attacks, only whether the basics hold). New console script `wstg-reflect` (`src/wstg/reflect.py`) and auto evidence `reflection-check` (level full, inputs katana-crawl and har-browse): each GET query parameter from the crawl and the main capture (deduplicated by path template and parameter names; static, logout, and state-changing paths skipped; at most 40) is sent once with a harmless marker - a random word followed by < " ' > - no script and no attack payload. Per occurrence it records the output context (HTML text, tag attribute, script block, comment) and whether each character came back raw, encoded (entities, JS escapes, URL encoding), or removed; REFLECTED-UNENCODED when a character that matters in that context is raw on an HTML response. Uses the logged-in storage state of har-browse when present. New `wstg-har xss-headers` (auto-run) reports CSP (missing / weak: 'unsafe-inline' without nonce or hash, 'unsafe-eval', wildcard or scheme sources), nosniff, and charset on the HTML pages of the capture. The manual injection steps are replaced; `xss-reflected-tests` is an optional confirmation for a REFLECTED-UNENCODED parameter. Dependency: none new (standard library).
- WSTG-INPV-02 (stored XSS) automated as a basic-defence check read from the capture; the tool stores nothing on the target. During the har-browse capture the tester types a marker such as `wstg01<"'>` into fields that are saved and shown later and opens the pages that show them (another role's capture, e.g. admin, may be added). New `wstg-har stored` (auto-run) finds the markers in what the browser sent (query, form, JSON) and every captured response that shows each one, across roles ("shown to admin"), and classifies each display with `reflect.classify`: STORED-UNENCODED when a character that matters in its context is raw on an HTML page, else encoded; markers never displayed are listed. Step 3 reuses `wstg-har xss-headers`; `xss-stored-tests` becomes an optional note for PDF/CSV/email display paths.
- WSTG-INPV-15 (HTTP splitting) step 1 now reuses reflection-check: `wstg-reflect` also reports HEADER-REFLECTED when the harmless marker comes back in the response Location header (no CRLF or attack payload sent), which is the precondition for response splitting and open redirect (also noted for INPV-19 SSRF). Those parameters are the ones to try CRLF against by hand in step 2. The remaining active INPV injection tests (04 HPP, 05 SQLi, 06 LDAP, 07 XML/XXE, 08 SSI, 09 XPath, 10 mail, 11 code, 12 OS command, 13 format string, 14 incubated, 16 raw request, 18 SSTI, 19 SSRF) stay manual: confirming them requires sending attack payloads and observing execution, which the tool deliberately leaves as guided manual steps; their candidate-discovery step 1 is already automated.
- WSTG-INPV-04 (HTTP parameter pollution) automated as `wstg-reflect --hpp` / auto evidence `hpp-check` (level full, inputs katana-crawl and har-browse): each GET parameter is sent twice with two harmless markers (no attack payload) and the output says whether the application uses the first value, the last value, or both (possible concatenation). This is the application's precedence rule; the front-end (WAF/LB) vs back-end discrepancy that makes pollution exploitable stays a manual, optional step (`hpp-tests`). Shared `_cookie_for` factored out of `run`.
- Surveyed ERRH, CRYP, BUSL, CLNT, APIT for further automation. Most steps were already automated (discovery/static scans) or are inherently manual (browser-driven confirmation, offensive payloads, source/developer review, business-logic abuse). Three safe, deterministic gaps closed, all catalog-only, no attack payload: (1) WSTG-CRYP-01 step 6 (curl TLS-version cross-check) wired to auto_run over the already-collected tls-versions-curl, flagging a completed TLS 1.0/1.1 handshake; (2) WSTG-CLNT-07 cors-probe also sends `Origin: null` to / and /api (step 1's detection already flags null+credentials); (3) WSTG-ERRH-01 error-probes gains an oversized query-value GET probe, scanned by the existing step-1 body grep. Left manual with reasons: BUSL-01..09 (business logic), CRYP-02 (padding-oracle attack), CRYP-04 KDF/source review, CLNT-01..06/08/10/11 confirmation (needs a browser driving payloads), APIT-01 cost/authorization (needs crafted abusive queries).
- WSTG-CRYP-02 (padding oracle) step 3 automated as a safe three-case probe; padbuster (step 4) stays manual. New console script `wstg-cryp padding-probe` (`src/wstg/cryp.py`) and the former manual evidence `padding-oracle-responses` promoted to auto (level full, inputs http-root-https, har-browse, session-token-samples). It gathers encrypted-looking values itself (anonymous Set-Cookie and hidden form fields from http-root-https, extra cookie samples from session-token-samples, logged-in session cookies from the har-browse storage state, and URL query values from the HAR), keeping only those that decode (hex, standard/urlsafe base64, or .NET UrlToken) to at least one block, a multiple of 8/16 bytes, and not readable plaintext. For each it sends three versions back - original, last byte of the last block flipped (bad padding), first byte of the second-to-last block flipped (content garbled, padding still valid) - re-encoded in the same codec and injected in the same channel (cookie header, query parameter, or a form POST), replaying the logged-in session for har-browse candidates. It reports the median status, length, and time of each case over `--repeat` requests and flags SUSPECTED-ORACLE when bad-padding differs from garbled-content (status or length; a large timing gap is reported as TIMING-DIFF to confirm by hand). No decryption is attempted, only the base host is contacted, and token values are never printed (name, codec, decoded length only). Step 3 became an `auto_run` `cat {ev:padding-oracle-responses}/stdout.txt` with a manual fallback for a value only reachable deep in a logged-in flow; padbuster now records to a new manual evidence `padding-oracle-confirm`, run only on a flagged candidate by agreement. `tests/test_cryp.py`: codec round-trips, candidate detection (plaintext/short rejected, 16-byte multiple preferred), mutation (padding broken vs kept), and a loopback PKCS#7 oracle (leaky -> SUSPECTED-ORACLE, constant -> no signal, no candidate -> recorded). Dependency: none new (standard library). Left manual, unchanged: CRYP-02 padbuster attack, CRYP-04 KDF/source review.
- WSTG-BUSL-04 (process timing) step 1 split into a tool-assisted timing measurement and a manual race step. New console script `wstg-timing diff` (`src/wstg/timing.py`): the tester names a request, the parameter, and two values (class A / class B) that pick the outcomes to compare (success vs failure, exists vs absent); the tool sends the two classes interleaved (A, B, A, B, ...) to cancel clock drift and load trends, discards warm-up requests, and reports per class the median and IQR of the round-trip time, the median response size, and the status codes. A two-sided Mann-Whitney U test (standard library, no SciPy - rank sums with tie correction and a normal approximation) gives the verdict: STATUS-DIFFERS (a direct state oracle), DISTINGUISHABLE (significant p < 0.01 and a median gap above measurement noise; a large size gap is flagged as a possible transfer-time confound), NOT-DISTINGUISHABLE, or INCONCLUSIVE. GET by default (--method POST --body for a form POST), --fixed NAME=VALUE for constant parameters, --har reuses a logged-in session; only the base host is contacted and the two compared values are not printed (class A / class B, length only). The race / timing-window (double-apply) half stays a separate manual step - it sends concurrent state-changing requests and its outcome is business-specific. `process-timing-tests` stays manual evidence; BUSL-04 step 1 now shows the `wstg-timing` command, step 2 is the manual race test, and the judge reads both. `wstg-timing` registered in pyproject.toml and tools.yaml. `tests/test_timing.py`: Mann-Whitney separation/overlap and too-few-points, quartiles, and a loopback app (delayed class -> DISTINGUISHABLE, uniform -> NOT-DISTINGUISHABLE, differing status -> STATUS-DIFFERS, values never printed, no answer -> exit 4). Dependency: none new (standard library). Left manual, unchanged: BUSL-04 race exploitation, the rest of BUSL-01..09.
- Read-only reconnaissance vs may-change-the-target split (owner request: run the safe recon freely, gate anything that could change the live site behind developer agreement, and show on the WSTG index whether recon is done). New evidence field `mutating: true` = running it may change the target's state (write methods, uploads, account/session changes, destructive payloads, side-effects such as emails or SSRF); it is independent of `passive` (no target traffic) and `heavy` (slow/noisy), and `catalog.check` refuses a mutating evidence that is also passive or has no load_note. Owner decision (asked): read-only-but-noisy scanners (nikto, ffuf, nmap, katana, wafw00f, traversal) and active lightweight probes (reflection/hpp markers, session-error malformed input, padding-oracle mutated cookies, odd Host headers) are reconnaissance, not mutating - only actual state change needs agreement. Result: the one mutating auto evidence is `http-methods-write` (PUT creates a file, DELETE removes it); 32 manual evidence are flagged (uploads, stored XSS, registration, lockout/brute, password reset, destructive injection sqli/code/command/ssti/mail/ssrf/ssi/xml/ldap/http-smuggling/host-header/format-string/incubated, business-logic abuse including the race, authz-bypass/privesc/idor). `runner.plan` leaves mutating evidence out of every Light/Full bulk run (the read-only recon phase), alongside after_capture; `runner.enqueue` gains `agreed` and refuses to collect a mutating evidence without it (CLI `collect --agree`, web Collect button sends `agree=1` behind a "MAY CHANGE THE TARGET" confirm). The Automatic evidence tab gets a separate "May change the target (needs the owner's agreement)" section; the evidence page, WSTG step evidence table, and Manual evidence tab show a "may change target" chip and warning box. WSTG index: new `ai_files.recon_state` (auto, non-mutating evidence a test uses) drives a "Recon" column (✓ / n/total / – when none needed) and a "Read-only recon: done X · pending Y of N" summary, so the tester can see when the reconnaissance phase is complete before asking for agreement on the change tests. New `wstg evidence-classify [-v]` prints the full split for review. Tests: runner (mutating excluded from plan; single collection needs agreed), catalog (only http-methods-write is auto-mutating; sample manual flags; mutating+passive and missing-note refused), ai_files (recon_state excludes the mutating evidence), web (auto tab shows the change section and gates collection on agree; index shows the recon column). Dependency: none new. The manual classification is catalog data and can be adjusted by flipping `mutating:` on any evidence.
- Fix: long collections (session-timeout runs up to 4 hours) were marked `failed · interrupted` without anyone stopping them. `Runner.recover()` marked every running job interrupted and removed every `.tmp-*` folder, and it ran not only at worker start but also in `wstg collect --run`; `scripts/setup-kali.sh` also restarted the worker on every update. Now a job is interrupted only when its worker is really gone (its process on this host no longer exists, or no heartbeat for `WSTG_JOB_STALE_SECONDS`); the temp folder of a live job and young temp folders (< 60 s, a manual edit being saved) are kept; an idle worker re-checks every 60 s, so a job of a crashed worker is still recovered. `wstg collect --run` runs only the job it queued (`claim(job_id)`), not the oldest queued one. New `wstg worker --busy` (exit 0 and list when jobs are running); `setup-kali.sh` restarts the web app but leaves a busy worker running and prints how to restart it later. Tests: a job of a live process on this host is left alone (and its temp folder kept), interrupted once the process is gone; a fresh heartbeat from another host is alive, a stale one is not.
- WSTG-CONF-04 steps 3 and 4 judge the ffuf JSON instead of listing it raw. New console script `wstg-ffuf` (`src/wstg/ffufcheck.py`, reads the JSON only, sends nothing; added to the auto_run local tools). A lab run of backup-ffuf listed hundreds of short common words (a, aa, aaa, abc, ...), which means ffuf's `-ac` did not filter a catch-all answer. The script groups results by status, word count, line count, content type, and redirect target (the fuzzed word in a redirect is written FUZZ) and leaves out a group holding at least max(10, 5%) of the results as a catch-all (soft 404, redirect of everything to the login page, SPA shell, proxy/WAF page). With `--baseline` (http-404 evidence) it also leaves out answers with the 404's status and a body size within 2%. With `--backup` it leaves out backup names that answer like their base name (`a.bak` like `a`: the extension is ignored) and archives answered with HTML. What is left is tagged STRONG (200; for a backup name, non-HTML type) or CHECK, then `verdict: CANDIDATES n (STRONG k)` / `NO-CANDIDATE` / `NO-RESULT`. A missing JSON (ffuf writes it only at the end: stopped or timed out) prints the names ffuf wrote to stdout.txt as PARTIAL, `verdict: INCOMPLETE`, exit 3. Registered in pyproject.toml and tools.yaml. `tests/test_ffufcheck.py` (catch-all, redirect-to-login, extension ignored, HTML archive, 404 look-alike, missing JSON) and the CONF-04 page test. Dependency: none new. Check on Kali: the real ffuf JSON fields (`input.FUZZ`, `content-type`, `redirectlocation`) of ffuf 2.x and the backup-ffuf output of the lab target.
- WSTG-INFO-05 step 9 ("Review in the browser only what the scans cannot see") automated from the capture (owner request: a manual F12 search was unclear, and the HAR already holds the screens). New `wstg-har source` view: from every target response body in the HAR (HTML, scripts, JSON, XML; third-party bodies skipped) and the new DOM snapshots, it lists secret-like values (AWS, Google, Slack, GitHub, Stripe keys, private keys, JWTs, `apiKey/password/secret/token = "..."` assignments), private addresses / localhost / .local .internal .corp .lan .intra hosts, URL hosts whose labels say dev / staging / test / uat / qa / sandbox / preprod, comments that read like developer notes (TODO, FIXME, debug, remove before, test account, ...), and every HTML comment (IE conditionals and separators dropped), each with the page paths where it was seen. Session cookie values and every secret-like value are masked (head + length), so the step's single-view command goes to the AI prompt like the other `wstg-har` views (`prompt.masked_har_view`); the step got an `ai_task` to sort real vs noise. `wstg capture` now also keeps the rendered DOM of each open target page every 3 s (newest per URL; at most 400 pages, 2 MB each, 40 MB in all) while the tester browses (Enter is read on a thread so the Playwright thread can poll), stored as `dom-<role>-<stamp>.jsonl` in the same evidence next to the HAR; a comment found only in the DOM is marked "only in the DOM: added by JavaScript". The AI prompt lists the DOM file without its content. The output notes gaps (no response bodies in the HAR; no DOM snapshots, i.e. a capture older than this change) and the step's operation says to capture again for a missing screen; `page-source-review` is now only for screens the capture cannot reach. Tests: `tests/test_har_source.py` (hits found, values masked, third-party and IE comments skipped, DOM-only marker, gap notes, prompt allowed, DomRecorder), a capture test for the DOM file. Dependency: none new. Check on Kali: DOM polling with a real Chromium (page.content() while the tester navigates, several tabs), and the hit volume on the lab target (tune the patterns if library code floods them).
- `wstg-har source` also lists script and style comments (owner choice: option 3 of "extract every `<!--`, or more"). A small tokenizer reads `//` and `/* */` comments of JavaScript bodies, `/* */` of style sheets, and the inline `<script>` / `<style>` blocks of HTML pages (template and JSON-LD scripts skipped), skipping string and template literals so `"https://..."` is not taken for a comment (regex literals are not parsed; a rare false comment is harmless). Library code is full of comments, so only comments that read like a developer note are listed (TODO, FIXME, hack, workaround, temporary, remove this, do not deploy, test account/server, password, credential, secret, internal, staging, bypass, hard-coded; no bare "bug"/"debug"), files of known libraries (vendor/, lib/, jquery, bootstrap, react, ... .js/.css) and license/tool comments (`/*!`, @license, copyright, eslint, webpack, sourceMappingURL) are skipped, and the section ends with how many comments were read and how many library files were skipped. A script seen both in the HAR and in a DOM snapshot is scanned once. About 0.4 s for a 5 MB bundle. Tests: tokenizer (strings, templates, CSS) and the section (note kept, plain/license/library/template comments left out).
- Questions for the system owner (owner request: evidence only the owner or developers can give - configuration, processes, design - should be asked in one go, and the WSTG index should show which are still open). New manual-evidence field `ask_owner: <question>` (catalog.check refuses it on auto evidence). Set on firewall-rules, file-permissions, crypto-review, role-definitions, provisioning-process, architecture-map (confirm the drafted map), and five new evidence split out of steps where the owner's answer was mixed into the tester's own record: test-accounts (one test account per role plus a second ordinary user; user names only, no passwords) for WSTG-IDNT-01 step 2, frontend-config (WSTG-INPV-16 step 1), monitoring-answer (WSTG-BUSL-07 step 1), admin-interface-protection (WSTG-CONF-05 step 5), cloud-storage-ownership (WSTG-CONF-11 step 4). A question counts as answered when its evidence is collected ("not applicable" as text is an answer). WSTG index: an "Owner" column (answered/total such as 0/1 or 1/1, linking to the list) next to Recon, and a "Questions for the owner: answered X · open Y of N" line. New page `/t/<name>/owner-questions`: every question with the tests that use it and a link to record the answer, plus the open ones as numbered plain text with a Copy button for an e-mail. The evidence page shows the question in a box and an "ask owner" chip; the Manual evidence tab shows the chip. `ai_files.owner_state` / `owner_questions`. Tests: catalog (the eleven, manual only), web (index counts and the IDNT-01 tooltip, page text with {fqdn} rendered, answered after a recorded answer, guest read-only, evidence page box). Not marked (judged a tester's own record): INFO-02's "confirm the package version with the owner" note, IDNT-03 step 3 (the owner disables the test account: an action, not information).
- Tools tab and request replay (owner request: a helper that replays a request recorded in Burp). New console script `wstg-replay` (`src/wstg/replay.py`, standard library only): reads a raw request as Burp shows it (Copy to file / copy and paste) or a Burp 'Save items' XML export (`--item N`, `--list`); https unless the Host names port 80 or `--scheme http`; drops Burp's connection headers (Connection, Keep-Alive, TE, Transfer-Encoding, Upgrade, Proxy-Connection), recomputes Content-Length, reduces Accept-Encoding to gzip/deflate, removes the line break a paste adds to a form/JSON body. Changes: `-X`, `--path`, `-H 'Name: value'` (empty removes), `--cookie name=value`, `--no-cookies`, `-p name=value` (set where it is: query, form body, top-level JSON key; else added), `--body`/`--body-file`. Output: send (status, size, time, title or Location; no redirect followed, certificate not checked; `--repeat N --pause S`, `--out DIR` saves request-N/response-N), `--curl`, or `--python` (a standalone stdlib script with a VALUES loop). Proxy: `--proxy` or the environment. New main tab **Tools** (`src/wstg/web_tools.py`, `/t/<name>/tools`, `/t/<name>/tools/replay`): paste a request, set changes, see the request as sent plus the curl command, the `wstg-replay` command line, and the Python script with Copy buttons (guests too). *Send once* is admin only, refused unless the host and port are in the target's scope record (`targets.check_command`), needs the owner-agreement box for a method other than GET/HEAD/OPTIONS/TRACE, goes through WSTG_HTTP_PROXY when set, and writes method, URL, and status (not headers or body) to the audit log. Tests: `tests/test_replay.py` (parsing, cleaning, changes, XML export, curl/Python output, a loopback send through the CLI, the web tab: guest convert and refused send, out-of-scope and no-agreement refusals, audit). Dependency: none new. 
- Request replay into a manual evidence (owner request: keep the requests and responses of hijacking-tests and similar evidence). Every manual evidence page of an FQDN target has a "Replay a request" box that opens the tool with `?ev=<evidence id>` (404 for an unknown ID, auto evidence, or evidence owned by another target). The tool then shows which evidence it is for and an "Add the request and response to <id>" box (ticked by default) with an optional caption; *Send once* adds one text item: the request as sent (cookies included: evidence is private, as the evidence descriptions ask), the response head and body (decoded; cut to the 1 MB text limit), or the error when there was no answer. The default caption is method, URL, and status. The audit entry names the evidence. Tests: link on the evidence page, item added with caption and full text, nothing added when unticked, refused IDs, text cut to the limit.
- Request replay: adding to the evidence is now a choice made after seeing the result (owner request), instead of a box ticked before sending. *Send once* shows the result and keeps it in `<evidence root>/<target>/_replay/<random token>.json` (mode 0600; older than a day removed on the next send); an *Add to <id>* button with an editable caption (default method, URL, status) adds it as a text item without sending again, then removes the kept file. A used, unknown, malformed, or other-evidence token is refused. Tests: nothing added by sending, the kept file and its mode, add without resend, no double add, bad token.
- Browser capture from the web (owner request: start har-browse and the other captures from the Tools tab instead of pasting `uv run wstg capture` into a terminal). New tool *Browser capture* (`/t/<name>/tools/capture`, `src/wstg/capture_run.py`): pick a role (user, anon, admin -> har-browse; logout -> har-logout; timeout, timeout-active -> har-timeout) and an optional start URL (scope-checked), *Start capture* (admin, audited) runs `wstg capture TARGET --role R --stop-file F --actor USER` as a background process in its own session, with the browser on the tool's host desktop: display `WSTG_CAPTURE_DISPLAY` (new setting), else the app's DISPLAY, else :0; XAUTHORITY defaults to ~/.Xauthority. The page refreshes every 5 s while it runs and shows the command's output; *Stop and save* writes `save` to the stop file (the CLI's new `--stop-file` replaces pressing Enter), *Discard* writes `discard` (the CLI then stores nothing and exits 2), and a *Kill* button (process group, SIGKILL) appears when a stop request is not honoured within 60 s. One capture per target; state in `<evidence root>/<target>/_capture/` (state.json, capture.log, stop). Links: the Automatic evidence tab's "Collected after a manual capture" rows and the after-capture box of an evidence page now have *Start capture (role)*, and the har-browse / har-logout / har-timeout pages link to the tool with the matching role. Tests: `tests/test_capture_run.py` (start/status/one-at-a-time/stop/kill with a `sleep` stand-in, display default, stop-file wait, CLI save and discard with a fake driver, web page and guest refusal, out-of-scope URL and bad role refused, links). Dependency: none new. Check on Kali: the browser window appears on the desktop when started by the systemd web service (DISPLAY/XAUTHORITY; set WSTG_CAPTURE_DISPLAY if the desktop is not :0). Restarting the web service (setup-kali.sh) ends a running capture, since it is in the service's cgroup.
- Capture: the browser now uses WSTG_HTTP_PROXY when it is set (like the collection commands; before, it only followed the proxy variables of the shell it was started from, which a capture started by the web service does not have), and the output says which URL it opens, through which proxy, and the result (status and final URL, or the first line of the error after 60 s). Reported on Kali: started from the web, the window stayed on a loading about:blank; confirmed on Kali as the proxy: with this change the capture started from the web works. Test: the configured proxy reaches the driver.
- WSTG-INPV-01 reflection-check refined after a lab run (owner report: many REFLECTED-UNENCODED, the same parameter listed several times, and no way to show the screen). (1) Each parameter is sent once per path template (`reflect.probes_of`), in the first URL that has it; before, every distinct set of parameter names on a page probed all its parameters again (Manager.aspx ?xslFile six times) and used up the 40-parameter limit. (2) Quote-aware contexts: `attr_delim` finds the quote around the attribute value at the marker and `js_delim` the JavaScript string quote, so an attribute counts only when its own quote comes back raw (raw ' inside a "-quoted value is harmless: these were most of the attribute hits), an unquoted value when > comes back raw, a script string when its own quote or < is raw, and script code (outside a string) is reported as "runs as code". Labels read `attribute ("-quoted)`, `script (in a '-string)`, `script (code)`; the stored view of `wstg-har` uses the same judgement (`reflect.judge`). (3) Under each REFLECTED-UNENCODED line the exact url sent and the response around the marker are printed, plus a note on showing it (open the url logged in as the role, Ctrl+U, search the wstg word); the step 4 operation and xss-reflected-tests describe this. Collect reflection-check again to get the new output. Tests: probe dedup, quote-aware cases (double/single/unquoted attributes, script strings and code), url and response lines.
- Paused collections get a time limit that fits them (owner report: backup-ffuf with WSTG_PAUSE=1 through the proxy ran 36,001 s and failed "timed out after 36000 s"; with `-p 1 -t 1` each of the ~33,250 requests takes the pause plus the response, more than the fixed 10 h). New evidence key `requests` (rough request count, needs `pause_args`): with WSTG_PAUSE set the time limit is `max(timeout, requests x (pause + 1))`, capped at 48 h (`catalog.paused_timeout`), used for the local and jump-host runs and shown on the evidence page. Set on content-ffuf (4750), backup-ffuf (33250: about 18.5 h at pause 1), vhost-ffuf (5000). Without a pause nothing changes. Tests: the limit with and without a pause, the cap, `requests` without `pause_args` refused. (ffuf writes its JSON only at the end, so a stopped run kept nothing: see the next item.)
- Resumable ffuf (owner request: keep the results as it goes and continue from there after a failure). New tool `wstg-ffuf-run --resume DIR [--chunk N] -- ffuf ARGS` (`src/wstg/ffufrun.py`): splits the `-w` word list into chunks of 100 words and runs ffuf once per chunk with `-o DIR/chunk-NNNN.json` (written as .part, renamed only when ffuf exits 0 and the JSON reads back); the next run skips the done chunks; when all are done they are merged into the `-o` file in ffuf's JSON format (results, config, original command line, `chunks`), so `wstg-ffuf` and the jq commands read it as before. DIR is reused only for the same scan: key.txt holds a hash of the word list and of the result-changing arguments (-o, -p, -t, -x, -rate, -s, ... left out, so changing WSTG_PAUSE or the proxy keeps the done chunks). New argv placeholder `{resume}` = `<evidence>/<target>/<id>/.resume` (kept between runs, removed by the runner once a version is stored complete; refused with `direct`). content-ffuf, backup-ffuf and vhost-ffuf use it. A stopped run loses at most one chunk (backup-ffuf: 700 requests, about 13 minutes at WSTG_PAUSE 1); each chunk repeats ffuf's -ac calibration (a few extra requests). The failed version still says failed; collect again to continue. Tests: `tests/test_ffufrun.py` (fake ffuf: merge, resume after a failed chunk, pacing change keeps chunks, other extensions start again, usage errors, runner keeps .resume until complete).
- WSTG-CRYP-02 step 4 (confirm a suspected padding oracle) made a Tools-tab button instead of staying a manual padbuster command (owner: everything is under agreement, and the candidate is just a dependency on the step-3 evidence, so it can be automated; keep it a tester-driven button, one candidate at a time). New `wstg-cryp padding-decrypt` subcommand (`src/wstg/cryp.py`): `--list` prints the candidate values gathered from http-root-https / har-browse / session-token-samples with no request; `--candidate N` recovers one plaintext block of the Nth value by the classic CBC byte-by-byte oracle attack (`decrypt_block`), sending a forged two-block value and classifying each response against fresh valid-padding (garbled) and invalid-padding reference measurements (`_classifier`). The in-house padbuster equivalent: reuses the probe's `gather`/codecs/`_request`, contacts only the base host, reuses the logged-in session, never prints a value, limited to the last block, `--pause` for WSTG_PAUSE, `--stop-file` to halt between bytes. New `src/wstg/cryp_run.py` runs it as a background process (like capture_run): `candidates()` lists without network, `start/status/request_stop/kill` in `<evidence>/<target>/_decrypt/`. Tools tab gets "Padding oracle decrypt" (`web_tools.py`, `tool_decrypt.html`): list the candidates, tick the agreement box, decrypt one (admin, audited), watch the live output, Stop/Kill, then add the result to the `padding-oracle-confirm` manual evidence; linked from that evidence page. padbuster stays documented as the manual alternative in the step. Tests: `tests/test_cryp_decrypt.py` (a loopback toy-cipher CBC oracle: last block recovered, --list sends nothing, out-of-range and single-block refused, stop file halts) and `tests/test_cryp_run.py` (candidates without network, command inputs, start/stop/kill, web page + guest 403 + agreement required, add finished result, evidence link). Dependency: none new.
- Fix: padding-decrypt pacing applies per oracle query. The attack uses repeat=1 and one _measure call per query, but _measure only slept *between* repeats, so --pause (WSTG_PAUSE) never fired during the thousands of byte-guess requests - they ran at full speed. decrypt_block now paces every query (a local `query()` sleeps `pause` before each request bar the first); the startup line shows the estimated time with a pause. Tests: --pause produces one ~pause sleep per query (not zero), and command() passes WSTG_PAUSE through as --pause.
- WSTG-BUSL-02 step 2 (forge a request with undisclosed parameters) made a Tools-tab button, like CRYP-02 step 4 (owner: everything is under agreement and the candidates are just a dependency on earlier evidence, so the mechanical send/record is automatable; keep it a tester-driven button). Only the evidence gathering is automated; the pass/fail stays with the step-3 AI judge, because "did the server trust the client's price?" needs the app's intended result, which a 200 response does not reveal. New `wstg-forge` (`src/wstg/forge.py`): `--list` gathers candidate requests from har-browse (state-changing requests and parameterised GETs to the target host, deduplicated by method/path-template/param-names) and candidate parameter names (a built-in business list - price, role, status, discount, isAdmin, userId, quantity, ... - plus hidden field names from katana-crawl responses), with no request sent; `--request N --param name=value` resends the request as captured (baseline) and once per parameter with it added or overridden (forged), reusing the request's own captured session cookie, and reports the status, the length delta, and whether the value is echoed. Forging a business parameter changes the target (mutating), so the send path needs `--agree`. Tools tab gets "Parameter forging" (`web_tools.py`, `tool_forge.html`): pick a captured request, edit the name=value lines (defaults price=1, discount=100, role=admin, isAdmin=true, status=approved, userId=1, quantity=1), tick the agreement box, send (admin, audited, scope-checked, WSTG_PAUSE paced), see the baseline-vs-forged table, and add the result to forge-request-tests (reusing the replay pending mechanism). Linked from that evidence page; the step text points at the button and keeps the wstg-forge/by-hand commands. The step-3 ai_task judge is unchanged. Tests: `tests/test_forge.py` (a loopback echo app: --list gathers and drops static, forge overrides vs adds and detects an echoed value, send needs --agree, out-of-range refused, run_variants added/overridden/echoed flags; web page lists and guards guest/agreement, no-har notice, forge_text + save to evidence, evidence link). Dependency: none new.
- Parameter forging made a batch background job (owner: the model is collect evidence now, judge later, to save WSTG time, and on this site nothing changes without a login session). `wstg-forge` now takes `--request N` repeatably and `--all`, plus `--stop-file`, and forges every selected request (baseline + one send per parameter) in one run, pacing with WSTG_PAUSE and stopping between requests on the stop file. New `src/wstg/forge_run.py` runs it as a background process like cryp_run (`_forge/`, start/status/request_stop/kill/result_text). The Tools tab page became decrypt-style: tick the requests to forge (or none for all), edit the name=value lines, tick the agreement box, Send (admin, audited, each selected request's host/port scope-checked), watch the live log, Stop/Kill, then add the whole batch to forge-request-tests. The earlier synchronous single-request send and per-request `forge_text` pending were dropped for this one uniform model (`run_variants` kept, used by tests). Tests updated in `tests/test_forge.py`: CLI `--all` and multiple `--request`, command() builds --request/--all/--param, web start/stop with a sleep stand-in, all-when-none-selected, guest/agreement guards, add finished batch, evidence link.
- Fix: the background Tools jobs (parameter forging, padding-oracle decrypt) reach a proxied target. Their ep.fetch calls read http_proxy/https_proxy from the environment, but forge_run/cryp_run started the subprocess without them (only WSTG_HTTP_PROXY was set), so against a proxy-only target every request timed out after 10 s. New `capture_run.proxy_env(cfg)` sets http_proxy/https_proxy from WSTG_HTTP_PROXY and clears no_proxy, like the collection runner; forge_run.start and cryp_run.start now launch with it. Also: the forge per-request header prints the parameter names (`#1 POST /Manager.aspx  params=action,xslFile  (role user)`), so several requests that share a path are distinguishable in the evidence. Tests: proxy_env sets the proxy and drops no_proxy; forge_run/cryp_run start pass the proxy env (fake Popen); the forge header shows param names.
- Guard: a forge batch will not silently overwrite an unsaved previous result (owner request). The `_forge` log is overwritten by the next run, and the evidence is only kept when the tester presses Add; so forge_run.start now refuses to start when the previous batch is finished but its result was not yet added to forge-request-tests, unless `discard=True`. A `_forge/added` marker is written by mark_added (called from the web add route) and cleared on the next run; status reports `added`. The Tools page shows a warning and a "discard the previous (unsaved) batch result" checkbox when a finished-but-unsaved result exists. Tests: start refused when unsaved, discard overrides, mark_added lets the next batch start, the web add route marks it added.
- The same unsaved-result guard added to the padding-oracle decrypt tool (cryp_run), for symmetry: start refuses when the previous decrypt is finished but not yet added to padding-oracle-confirm, unless discard=True; mark_added (from the web add route) records the save, status reports `added`, and the page shows the warning and discard checkbox. Tests mirror the forge ones.
- WSTG-INPV-01 step 4 (confirm a REFLECTED-UNENCODED parameter in the browser) automated as a Tools-tab button, "Reflected XSS confirm". `wstg-reflect confirm` reads the REFLECTED-UNENCODED parameters from reflection-check (no request on `--list`), and for each sends a standard, context-appropriate sentinel payload (a tiny inline `<script>` that sets a window flag; no attack, no data access) in a headless Chromium (Playwright, injectable for tests), reusing the har-browse session, and reports CONFIRMED-EXECUTED vs NOT EXECUTED (so the page's CSP, an encoder, a filter, or a WAF is part of the verdict) with a screenshot per parameter. It sends a real payload, so it runs by agreement (`--agree` / the confirm box). Background runner `xss_run.py` mirrors forge/decrypt (start/stop/kill, stop-file, proxy env, the unsaved-result guard); the web add route stores the text log and the screenshots in xss-reflected-tests. Catalog step 4 and the evidence description updated; the manual Ctrl+U path is kept as the alternative.
- WSTG-INPV active-probe steps: a shared injection probe engine (`wstg-inject`, `inject.py`) drives the Tier-A tests from payload packs (data). It reuses forge's request gathering and sending, appends each pack's standard payloads to a parameter's value (no bypass fuzzing, no scanner), and classifies the response with four classifiers: error (an engine error signature the baseline lacked), boolean (a TRUE payload keeps the page while a FALSE one clearly changes it), eval (an unusual arithmetic result appears, for SSTI), and time (a sleep payload makes the response markedly slower, confirmed twice). Evidence-first: it reports SUSPECTED-<kind> per parameter and the per-WSTG AI judge decides. Stage 1 ships the engine with the sqli (WSTG-INPV-05: error/boolean/time) and ssti (WSTG-INPV-18: eval) packs and the CLI; the web Tools button, the background runner, and the remaining Tier-A packs (xpath, ldap, ssi, crlf/splitting, os-command time) follow.
- Injection probe, Stage 2: the web Tools button "Injection probe" with a pack selector, the background per-pack runner (`inject_run.py`, folder `_inject/<pack>/` so packs do not collide, start/stop/kill, stop-file, proxy env, the unsaved-result guard), and the catalog wiring for WSTG-INPV-05 (sqli) and WSTG-INPV-18 (ssti): step 2 of each now points to the button, the result is added to sqli-tests / ssti-tests, and the evidence pages link back. sqlmap confirm (INPV-05 step 3) stays manual.
- Injection probe, Stage 3: three more Tier-A packs, added as data reusing the existing classifiers. xpath (WSTG-INPV-09: error + boolean), ldap (WSTG-INPV-06: error + a wildcard match/no-match boolean), cmd (WSTG-INPV-12: time-based only, benign sleep/timeout/ping behind several separators). Each pack's result is added to its existing manual evidence (xpath-injection-tests, ldap-injection-tests, command-injection-tests); step 2 of each test points to the Tools button, with the authentication-bypass and in-band/out-of-band cases left as manual checks. Remaining Tier A: SSI (INPV-08) and response splitting (INPV-15, needs response-header access).
- Injection probe, Stage 4 (Tier A complete): the ssi (WSTG-INPV-08) and crlf (WSTG-INPV-15) packs. ssi uses a new classifier - it appends a harmless `<!--#echo var="DATE_GMT"-->` plus a marker and flags SUSPECTED-ssi when the marker reflects but the directive is consumed server-side (never #include or #exec). crlf needs response headers, so `ep.Answer` now carries the header list; the classifier appends a CRLF and a test header and flags SUSPECTED-crlf when that header appears in the response. Results go to ssi-injection-tests and http-smuggling-tests; step 2 of each test points to the button, with #include/#exec and request smuggling left manual. Seven packs total (sqli, ssti, xpath, ldap, cmd, ssi, crlf).
- WSTG-INPV-07 step 2 (XML injection / XXE) semi-automated as a Tools-tab button, "XML injection / XXE" (owner: same evidence-first model - automate the in-band parts, leave what needs an OOB listener or a crafted upload manual). New `wstg-xxe` (`src/wstg/xxe.py`): gathers the XML-bodied requests from har-browse (Content-Type application/xml, text/xml, soap+xml - a dedicated module because the mutation rewrites the whole XML body, not a parameter value as the inject engine does), and for each sends two standard payloads reusing the captured session: a structure break (a stray `]]>`, an unmatched tag and a bare entity injected into a text node; SUSPECTED-xml-struct when a new XML parser error appears) and an in-band XXE probe (a DOCTYPE declaring an external entity to a unique, NON-existent local path `file:///nonexistent/wstg-<token>`, referenced from a text node; SUSPECTED-xxe-inband when that token echoes back - the parser tried to resolve the external entity, so no real file is read). A separate control marker checks whether the app echoes the request body; if it does, the in-band result is reported as inconclusive-echo rather than as a finding. Background runner `xxe_run.py` mirrors xss_run/inject_run (folder `_xxe/`, start/status/request_stop/kill, stop-file, proxy env, the unsaved-result guard, result added to xml-injection-tests). The Tools page lists the captured XML requests with Check all/Uncheck all, the agreement box, and the live log; the evidence page links back. Catalog step 2 rewritten to point at the button for the in-band parts and to keep out-of-band XXE (an http:// entity to a host you control) and upload-borne XML (docx, svg, SAML) as manual steps; step-3 AI judge unchanged. It sends active payloads, so it runs by agreement (`--agree` / the box). Tests: `tests/test_xxe.py` (body surgery unit tests; loopback apps for structure break, in-band XXE via a failed-external-entity error echo, body-echo → inconclusive, safe app → clean, --list, --agree required, non-XML request ignored) and `tests/test_xxe_run.py` (candidates from the HAR, command build, web page + guest 403 + agreement required, start/stop, add finished result, unsaved-result guard, proxy env, evidence link). Dependency: none new (standard library). Remaining non-automated INPV: the OOB-dependent ones (blind XXE/SSRF, mail, code, incubated, reset-link) need an OOB/collaborator listener; raw-request, format-string and request smuggling stay manual.
- XML injection / XXE probe generalised to find entry points from the recon crawl, so it works across sites without a hand-made XML capture (owner: multiple sites to WSTG, want it generic). A lab run showed the real shape: the XML "entry points" step 1 finds are often GET parameters that name a server-side XML file (for example `Manager.aspx?xslFile=<name>.xsl&xmlPreview=<name>.xml`, server-side XSLT), not XML request bodies - so the body-only tool correctly found nothing. `wstg-xxe` now gathers candidates by reusing the injection engine's request/param gathering (`inject.gather` = har-browse requests + katana-crawl GET params, real values preserved) and covers three XML input shapes: body (an XML request body), param-xml (a parameter whose value is inline XML), and param-ref (a parameter whose value ends `.xml` or whose name is XML-ish - xml/xmlPreview/soap/data/doc/...). For body and param-xml it prepends an external-entity DOCTYPE to the existing XML and injects a structure-break into a text node; for param-ref it substitutes a self-contained external-entity XML document (and a malformed one) as the value. Detection unchanged: a new XML parser error -> SUSPECTED-xml-struct; the unique non-existent SYSTEM-path token echoed back -> SUSPECTED-xxe-inband; a benign control marker guards body/value echo -> inconclusive-echo (this correctly downgrades a filename handler that echoes "file not found: <value>", which cannot be told from entity resolution). A filename-only handler that does not reflect comes back clean, and the real exposure there (path traversal / SSRF on the file parameter) is covered by ATHZ-01 and INPV-19, noted in the step text. `xxe_run` now passes --katana too and the Tools page / evidence gate require katana-crawl OR har-browse (like the injection probe); the list shows the kind and the parameter. Catalog step 2 updated. Tests extended in `tests/test_xxe.py` (param-ref XXE detected, filename-only clean, filename echo -> inconclusive, inline-XML param structure break, non-XML ignored) and `tests/test_xxe_run.py` (candidates from the crawl, kind/name fields). Still manual: OOB XXE (external http:// entity / remote DTD) and upload-borne XML (docx, svg, SAML). Dependency: none new.
- WSTG-INPV-11 step 2 (code injection) in-band eval/time automated by adding a `code` pack to the injection engine (owner: same evidence-first model; multiple sites). The pack reuses the engine's existing eval and time classifiers with no new code path: eval payloads break out of a string/statement and print an arithmetic marker (`;print(7*191);//`, `'+str(7*191)+'`, PHP/Python/concatenation contexts) - SUSPECTED-eval only when `1337` returns and the payload text does not, so a reflected value is not a hit; time payloads call a language-level sleep (`;sleep(5);//`, `__import__('time').sleep(5)`), not an OS command (that is the `cmd` pack), confirmed twice. No command output is read and nothing is written. The web Tools button, background runner, and unsaved-result guard are already data-driven, so the pack appears automatically; its result is added to `code-injection-tests` (`PACK_EVIDENCE`). Catalog step 2 rewritten to point at the button for the in-band part, to route file inclusion (LFI/RFI, PHP wrappers, log/session poisoning) to WSTG-ATHZ-01 step 2 (`wstg-trav`, already automated), and to keep deserialization gadgets and out-of-band confirmation manual; the step-3 judge is unchanged. Tests added to `tests/test_inject.py` (eval marker detected, language sleep detected, plain reflection stays clean). Eight packs total (sqli, ssti, code, xpath, ldap, cmd, ssi, crlf). Dependency: none new.
- WSTG-INPV-13 step 2 (format string) automated as two separate probes in the injection engine, kept apart so the read-only probe and the dangerous one are distinct buttons (owner: automate as much as possible, split leak and crash, state the site-down risk). `fmt-leak` ("Format-string leak probe (read-only, %x/%p)") appends pointer/hex specifiers after a unique marker and reports SUSPECTED-fmt-leak when the marker is followed by dereferenced stack values and not the literal specifier text (a reflected value has a `%` and does not match), so it only reads memory. `fmt-crash` ("Format-string crash probe") appends %s dereferences and reports SUSPECTED-fmt-crash when the baseline answered (<500) but the specifier makes it fail - a lost connection or a new 5xx, confirmed once. Neither sends %n (memory write). New Pack fields `fmt_leak` / `fmt_crash` / `warn`; both packs map to `format-string-tests` in PACK_EVIDENCE (independent run folders, same evidence bucket). Availability risk is surfaced everywhere: `fmt-crash` carries a `warn` shown as an "Availability risk" box on the Injection probe page (passed through `inject_context` as `pack_warn`), the format-string-tests evidence page links both probes with the same warning (a dedicated block, since the evidence->pack map is one-to-one), and catalog step 2 spells out that the crash probe can take a shared-process site down and that the leak probe is preferred first. Identifying native C/C++ components (step 1) stays manual; format string is rare in pure web stacks (almost always clean). Tests: leak detected / literal reflection clean / crash detected / safe app clean in `tests/test_inject.py`, and both-packs-with-risk links plus the fmt-crash page risk box in `tests/test_inject_run.py`. Ten packs total (sqli, ssti, code, xpath, ldap, cmd, ssi, crlf, fmt-leak, fmt-crash). Dependency: none new.
- WSTG-INPV-14 step 2 (incubated vulnerability) wired to the capture marker-tracking instead of a new probe (owner: incubated fires on a different path, later, and often off-channel, so a single-request pack is the wrong tool and would give false confidence). Step 2 is now auto-run and reuses `wstg-har stored {ev:har-browse}/items/*` - the same cross-role, cross-page stored-marker tracking as WSTG-INPV-02: a marker stored on one path and rendered raw on another path or to another role (an admin screen, a report page in the capture) is the incubated HTML fire point. The operation guides the tester to visit the later-processing paths step 1 lists (report, export, admin, print/pdf preview) during the capture so the fire point is recorded. Off-channel fire points stay manual in incubated-tests: a batch/cron job, a generated PDF/CSV, an email, a webhook, or an external system - these need the later process triggered and often an out-of-band observation. The judge (step 3) reads har-browse + incubated-tests, deciding from the marker tracking plus any manual off-channel chain, and lists later paths not captured. Catalog-only change (no new code); the auto-run command is already a known local tool. Still manual: the off-channel half (inherent to incubated vulnerabilities).
- incubated-tests evidence page given a "Checked from the capture" okbox (owner wanted an actionable entry like the other evidence pages): it links to WSTG-INPV-14 step 2 (where the stored-marker tracking runs on the capture) and to Browser capture (to type the markers and open the later-processing paths), and says this page is for the off-channel chain only. Template-only; no Collect button because the automation is a capture analysis on the WSTG page, not a collected evidence (a real Collect would duplicate INPV-02 and conflate the manual off-channel record).
- Browser capture page now carries a "While you walk" checklist so a tester does not have to recapture: type a distinct stored marker (wstg01<"'>) into each stored-and-shown field, save it, and open every page that displays it including admin/report/export/print/PDF paths (feeds WSTG-INPV-02 stored XSS and WSTG-INPV-14 incubated), capture the admin role too if it can see the input, and walk each account flow once. The incubated-tests okbox now points at that checklist instead of repeating the marker instruction. Template-only.
- WSTG-INPV-14 split into an automatable auto evidence and a manual one (owner: separate what can be automated from what stays manual). New auto evidence `incubated-probe` (level full, after_capture login, input har-browse, read-only - sends nothing) runs `wstg-har stored {ev:har-browse}` and collects the stored-marker trace: a marker typed into a stored field during the capture and shown STORED-UNENCODED on another path or to another role is the incubated HTML fire point. It gets a normal Collect button on its evidence page (shown in the "Collected after a manual capture" table). `incubated-tests` stays manual but is now scoped to the OFF-CHANNEL half only (batch/cron, PDF/CSV, email, webhook, external) that a capture cannot observe. INPV-14 steps are now: 1 map paths (auto), 2 collect incubated-probe (auto_run cats its stdout), 3 record off-channel (manual, incubated-tests), 4 judge (reads incubated-probe + incubated-tests). To let a collected auto evidence pass the capture folder with no shell glob, `wstg-har` now expands a directory argument to the HARs under items/ (`har._expand`); file arguments are unchanged, so the existing auto_run step commands (`{ev:har-browse}/items/*`) still work. `wstg-har` added to tools.yaml (its argv is now validated as an auto evidence tool). The incubated-tests okbox points to incubated-probe; INPV-02 is untouched (its inline stored-marker step stays as is). Tests: directory-arg expansion in test_har.py, the two incubated evidence pages in test_inject_run.py. Dependency: none new.
- Browser capture "While you walk" checklist expanded to cover every test that reads the one har-browse capture, so a tester gets better evidence without recapturing: stay logged in and do not log out in the main walk (logout/timeout have their own captures) - session cookies, reissue, padding oracle; open the sensitive logged-in pages and let JS finish - cache headers, framing, token-in-URL/plain-HTTP, client storage, page-source secrets; do the state-changing actions - CSRF, error probes, entry points; use search/filter/forms - reflected XSS and HPP; type stored markers and open admin/report/export/pdf (capture the admin role too) - stored XSS and incubated; walk each account flow once - the flow timeline; follow one external link and trigger one error page - Referer leak and error exposure. Template-only.
- WSTG-INPV-16 step 2 (raw/malformed requests) semi-automated as a new Tools-tab probe "Raw request probe" (`wstg-raw`, `rawreq.py` + background `rawreq_run.py`), owner scope: automate as much as possible, including the raw parser probes, with the availability risk stated. Two families, both contacting only the base host over a raw socket (http.client would normalise the malformed bytes away): (1) normalisation bypass - for each path the front end should block (typed from frontend-config, plus paths seeded from katana-crawl), send the canonical request and, when it is blocked (401/403/404/405), a battery of variants (case, trailing dot/slash, `%2f`, dot segments, `/%2e`, a semicolon parameter like `/app/..;/admin`, an encoded first char); a variant that is not blocked and <500 is SUSPECTED-bypass. (2) parser battery to `/` - a duplicate Host, a duplicate Content-Length, bare-LF line endings, an unrelated Host, an unknown method; a smuggling/routing precondition accepted (2xx/3xx) is SUSPECTED-parser. The oversized-header step (one header raised 2k->16k) is opt-in (`--agree-oversized` / a separate checkbox) because it can destabilise the parser; it stops at the first limit and flags "no limit" only if the cap is still accepted. Sends raw/malformed requests so it needs `--agree`; the connection target never changes (a bad Host header still goes to the base host, keeping it in scope). Saved to the manual `raw-request-tests`; the evidence page links the tool; catalog step 2 points at the button, keeps step 1 (frontend-config from the owner) manual, and leaves real-body request-smuggling confirmation manual. The INPV-16 judge confirms each lead against frontend-config (a variant the front end still blocks is a pass). New console script `wstg-raw`; added to tools.yaml. Tests: `tests/test_rawreq.py` (variants, candidate dedup, bypass detected / all-blocked clean / open path, parser battery, oversized opt-in, --agree, --list) and `tests/test_rawreq_run.py` (candidates incl. parser battery and crawl seeding, command build, web page + guest 403 + agreement, start/stop, add, unsaved guard, proxy env, evidence link). Dependency: none new (standard library sockets/ssl).
- WSTG-INPV-17 step 2 (Host header injection) semi-automated as a new Tools-tab probe "Host header probe" (`wstg-host`, `hostinj.py` + background `hostinj_run.py`), owner scope: multi-path + multi-header reflection plus an opt-in cache-poisoning check. It extends step 1's single-request host-header-probe across several paths (seed paths `/`, login, reset, account, plus katana-crawl and typed paths) and several forging headers (Host override, X-Forwarded-Host, X-Host, X-Forwarded-Server, Forwarded, a duplicate Host over a raw socket, an absolute-URI request line), with a unique host marker per run; SUSPECTED-host-injection when the marker is reflected into a Location redirect, another response header, or an absolute URL in the body (a generated link). The connection target never changes (a forged Host still goes to the base host, keeping it in scope). With --agree-cache it runs a cache-poisoning check that only ever poisons a unique cache-buster URL (forged X-Forwarded-Host + ?wstgcb=<rand>, then a clean read): SUSPECTED-cache-poison if the clean read returns the marker - low risk because no real user requests that URL. Needs --agree. Saved to the manual host-header-tests; the evidence page links the tool; catalog step 2 points at the button and keeps the password-reset email link a manual out-of-band check (the probe cannot read the email), which is the high-severity case. New console script wstg-host; added to tools.yaml. Tests: tests/test_hostinj.py (variants, reflection in Location / body, clean app, cache poisoning, --agree, --list) and tests/test_hostinj_run.py (candidates, command build, web page + guest 403 + agreement, start/stop, add, unsaved guard, proxy env, evidence link). Dependency: none new (standard library sockets/ssl).
- WSTG-INPV-19 step 2 (SSRF) semi-automated as a new Tools-tab probe "SSRF probe" (`wstg-ssrf`, `ssrf.py` + background `ssrf_run.py`), owner scope: in-band reflection probe + OOB token payloads + opt-in risky schemes. It reuses the inject engine's parameter discovery (`inject.gather`), keeps only inputs that take a URL or host (by name - url, image, webhook, redirect, next, ... - or because the current value already looks like a URL), and replaces the value with SSRF targets: cloud metadata (169.254.169.254, metadata.google.internal, the IPv6 metadata address), loopback and internal addresses, notation bypasses (127.1, 0x7f000001, 0177.0.0.1, 2130706433, [::1]) and file:///etc/passwd. SUSPECTED-ssrf when fetched content comes back that the untouched baseline did not have (a root:...:0:0: line, a cloud-metadata signature). The connection target never changes (a forged value still goes to the base host, keeping it in scope). With --oob HOST it emits unique-token payloads (http://<token>.HOST and HOST/<token>) for the blind case and prints the token - the tester watches their own interaction log (the probe cannot read it), verdict oob-sent. The gopher:// and dict:// scheme probes (which can poke an internal service such as redis/memcached) are read-only INFO/PING and stay off until --agree-schemes. Needs --agree. Saved to the manual ssrf-tests; the evidence page links the tool; catalog step 2 points at the button and keeps the blind case, DNS rebinding and open-redirect chains manual. New console script wstg-ssrf; added to tools.yaml. Tests: tests/test_ssrf.py (URL-input filtering, file:// + metadata reflection, clean app, opt-in schemes detect redis, OOB token + oob-sent, --agree, --list) and tests/test_ssrf_run.py (command build, web page + guest 403, no-candidate guard, start with options + stop, add, unsaved guard, proxy env, evidence link). Dependency: none new (standard library; reuses inject/forge/entrypoints).
- WSTG-ERRH-01 step 2 (error handling) semi-automated as a new Tools-tab probe "Error-handling probe" (`wstg-errh`, `errh.py` + background `errh_run.py`). Step 1 (error-probes) hits a few fixed root URLs; this drives errors across the endpoints the crawl and HAR found: for each request it resends with a quote (plus angle/escape chars), an oversized value, and a non-numeric value in place of each parameter, adds a broken-JSON body for JSON requests, and asks for a random non-existent sub-path, then scans every response for a disclosure marker the untouched baseline did not have (stack traces Python/JVM/.NET/PHP, SQL engine errors, internal file paths, framework debug pages Werkzeug/Whoops/ASP.NET/Rails, language error banners) and reports SUSPECTED-leak with the endpoint, trigger and status, across 4xx/5xx and JSON/HTML. Repeats each request's own method only (a GET stays a GET); contacts only the base host; needs --agree. Saved to the manual error-handling-tests; evidence page links the tool; catalog step 2 points at the button and keeps crawl-missed endpoints / odd content-types manual. Reuses inject.gather + forge send; new console script wstg-errh in tools.yaml. Tests: tests/test_errh.py and tests/test_errh_run.py. Part of the ERRH/CRYP/BUSL/CLNT automation batch.
- WSTG-CLNT-04 step 2 (client-side open redirect) semi-automated as a new Tools-tab probe "Open-redirect probe" (`wstg-redir`, `openredir.py` + background `openredir_run.py`). For each redirect-controlling input the crawl/HAR found (next, url, return, redirect, ...) it puts an external non-resolving marker host (wstg-redirect.example) in the value with the usual bypass shapes (//marker, https://marker, https:marker, /\marker, encoded //marker) and reports SUSPECTED-open-redirect when the marker comes back in a Location header (via a no-redirect fetch that reads the 30x), a meta refresh, or a JS navigation sink (location/assign/replace/window.open); a bare reflection is reported as `reflected` for a browser to confirm. Does not follow redirects, marker does not resolve (nothing navigates off-site), contacts only the base host, needs --agree. Saved to client-redirect-tests; evidence page links the tool; catalog step 2 points at the button. New console script wstg-redir in tools.yaml. Tests: tests/test_openredir.py and tests/test_openredir_run.py. Part of the ERRH/CRYP/BUSL/CLNT batch.
- WSTG-CLNT-01/02 step 2 (DOM-based XSS / JS execution) semi-automated as a new Tools-tab probe "DOM-XSS probe" (`wstg-domxss`, `domxss.py` + background `domxss_run.py`). For each page the crawl found it drives a marker payload from a client-side source - the URL fragment (#...) and each query parameter - into a sink in a real headless Chromium (Playwright), reusing the captured session, and reports SUSPECTED-dom-xss when the payload executes: a window flag (__wstgdom) set by an onerror/onload handler or by a hooked alert/confirm/prompt. Payload set covers innerHTML/document.write (img/svg), eval/Function (JS breakout) and javascript: sinks. Pages loaded read-only; needs --agree; the browser driver is injected in tests so no real browser is needed in CI. Saved to dom-xss-tests (shared by CLNT-01/02/03); evidence page links the tool; catalog CLNT-01 and CLNT-02 step 2 point at the button and keep DevTools source-to-sink tracing (postMessage, document.referrer, click/hashchange-gated sinks) manual. A reflected server-side hit stays WSTG-INPV-01/reflection-check. New console script wstg-domxss in tools.yaml. Tests: tests/test_domxss.py (injected driver) and tests/test_domxss_run.py. Part of the ERRH/CRYP/BUSL/CLNT batch.
- WSTG-BUSL-01 step 2 (server-side business-data validation) semi-automated as a new Tools-tab probe "Validation probe" (`wstg-busl`, `busl.py` + background `busl_run.py`). It parses the crawled HTML forms (katana-crawl responses, har-browse snapshots) for client constraints (a number input's min/max, maxlength, required, typed inputs number/email/date/url), submits each same-origin form once with constraint-respecting values (baseline), then once per field with a value that breaks its constraint (below min, above max, over maxlength, wrong type, empty), and reports SUSPECTED-accepted when the server answers the violation like the valid baseline (the client-only-validation failure) vs enforced when it rejects (4xx or a validation message). Reuses the first logged-in HAR session cookie (reflect._cookie_for). MUTATING - submitting forms may change state - so it is kept out of recon and runs only with --agree; the tool page shows a prominent mutating warning. Saved to logic-validation-tests; evidence page links the tool; catalog step 2 points at the button and keeps inconsistent-total/out-of-order/account-specific business rules manual. New console script wstg-busl in tools.yaml. Tests: tests/test_busl.py (form parser + loopback no-validation/validates apps) and tests/test_busl_run.py.
- WSTG-BUSL-03 step 2 (integrity checks) semi-automated as a new Tools-tab probe "Integrity probe" (`wstg-busl3`, `busl3.py` + background `busl3_run.py`), owner request. Where the Parameter forging tool (BUSL-02) changes a plain value, this one tampers with the *signature* forge never touches: it scans the logged-in capture (har-browse) for every request carrying a signed token - a JWT (three base64url segments whose header decodes to a JSON object with `alg`) or an opaque `body.signature` value under a suggestive name (token/jwt/session/sig/mac/...) - in the Authorization header, a cookie, a query or a body parameter, sends the request as captured (baseline), then once per tampering: JWT -> alg=none (header rewritten, signature dropped), signature stripped, signature byte flipped, payload byte flipped under the original signature; opaque -> signature stripped, flipped, or body changed under the signature. It reports SUSPECTED-accepted when the server answers a tampered request like the baseline (<400, same status: the signature is not enforced, the BUSL-03 failure) vs rejected (>=400) vs inconclusive (baseline itself errored - a stale captured session). Reuses the request's own captured session (cookie + Authorization) via `forge._headers`/`_body` + `entrypoints.fetch`; the connection target never changes (only this host). MUTATING - resending authenticated requests may change state - so it is out of recon and needs --agree; one run per target, same background-process/state/add pattern as busl. Server-side log collection (the owner's second ask): a new manual evidence `integrity-server-logs` holds the nginx (access/error, with a `log_format` that records status/upstream/Authorization and sample lines for a rejected stripped-sig JWT vs an accepted alg=none) and IIS/ASP.NET (W3C log fields incl. sc-substatus 401.2, plus the `Microsoft.IdentityModel.Tokens` IDX10511/IDX10518 signature-validation exceptions) logs to confirm the server DETECTED and LOGGED each tamper, and whether the audit trail is append-only. Catalog BUSL-03: step 1 = tamper plain values/totals/hidden fields (points at Parameter forging + manual rules), step 2 = this probe (Tools button) + collect integrity-server-logs, step 3 judge reads both evidences. New console script wstg-busl3. Tests: tests/test_busl3.py (detection/mutation/classify units + loopback verify-app rejects every tamper / trust-app flags accepted / opaque cookie token / --agree guard). This extends the ERRH/CRYP/BUSL/CLNT step-2 batch (the "integrity" item previously listed as manual-by-nature is now automated for its signature side; recalculation of a total and audit-trail review stay manual).
- WSTG-BUSL-04 step 2 (process timing - the timing-window / race half) tool-ised as a new `race` subcommand of the existing `wstg-timing` (`timing.py`) plus a background `timing_run.py` and a Tools-tab probe "Race probe", owner request. Step 1 (the response-timing side-channel) was already the `wstg-timing diff` command shown on the WSTG page; step 2 was manual ("fire concurrent requests by hand"). `race` reuses `forge.gather_requests` to list the capture's state-changing requests, takes one (`--request N`) and fires `--count` identical copies CONCURRENTLY - a `threading.Barrier(count)` releases every thread at once so they truly race - via `forge._send` (reuses the captured session cookie, only the base host). It groups the answers by a signature of status + size + a sha1 of the body (bodies are NEVER printed - they may hold customer data) and reports SUSPECTED-double-apply when >=2 concurrent requests returned a success status (2xx/3xx - a one-time guard that is not atomic), single-success when exactly one did (the guard looks atomic), or none-succeeded; it also prints the send/response spread so a run that serialised rather than raced is visible (NOTE appended when the send spread > 250 ms). MUTATING and bursty (it performs the action several times at once) so it needs --agree, stays out of recon, and the tool page carries a prominent warning; count capped 2..60 (default 20). Saved to the existing manual `process-timing-tests`; the evidence page links the tool; catalog step 2 now points at the button and keeps confirming the real business effect (balance/stock/coupon changed more than once) a manual add, since only the application state proves a double-apply; step 3 judge unchanged (fail on DISTINGUISHABLE/STATUS-DIFFERS in step 1 or double-apply in step 2). No new console script (same `wstg-timing`); tools.yaml note updated. Tests: race cases added to `tests/test_timing.py` (loopback double-apply vs atomic-guard apps, --list, --agree guard, --request range, bodies-not-printed) and new `tests/test_timing_run.py` (command build with request+count, web page + guest 403 + agreement + bad-request guard, start/stop, add, unsaved guard, proxy env, evidence link). The timing-window race finishes the automatable half of BUSL-04 (BUSL-03 integrity was the previous addition; the remaining BUSL tests stay manual by nature: use-count/race limits, workflow order, misuse detection, file upload).
- WSTG-BUSL-05 step 2 (number of times a function can be used) tool-ised as a new `wstg-limit` (`limit.py`) + background `limit_run.py` + Tools-tab "Usage-limit probe", owner request. BUSL-05 was restructured from 2 steps to 3 to match its siblings (owner chose "3-step restructure"): step 1 identify the limited function and its intended limit (manual), step 2 the automated repeat/reset probe (this), step 3 judge (moved from the old step 2 - renumbers the judge, acceptable on a dev DB). The probe reuses `forge.gather_requests` to list the capture's state-changing requests, takes one (`--request N`) and sends it `--repeat` times IN A ROW, recording each answer's signature (status + size + sha1 of the body; bodies never printed). Verdict: SUSPECTED-no-limit when every response matches the first (nothing stopped the repetition), else limit-observed at the first use whose signature differs (the likely enforcement point - the judge confirms it is a refusal, not variance). With `--reset-session`, after a limit is seen it resends up to 3 times with the session cookie removed (`dataclasses.replace(r, cookie="")`) and flags SUSPECTED-session-reset-bypass when a no-session request reproduces the first success (a per-session counter a fresh session resets). The concurrency bypass is deliberately NOT duplicated - it is the BUSL-04 Race probe (`wstg-timing race`), referenced from the step and the tool page. MUTATING (repeating performs the action each time) so it needs --agree, stays out of recon, repeat capped 2..30 (default 12), load note on real side effects (withdrawals/OTP). Saved to the existing manual `function-limit-tests`; evidence page links the tool; new console script `wstg-limit` in tools.yaml. Tests: `tests/test_limit.py` (loopback no-limit / per-session-limit / global-limit apps -> no-limit, limit-observed at use #2, session-reset bypass vs no bypass, --agree, --request range, bodies-not-printed) and `tests/test_limit_run.py` (command build with request/repeat/reset, web page + guest 403 + agreement + bad-request guard, start/stop, add, unsaved guard, proxy env, evidence link). Confirms the automatable half of BUSL-05; workflow order (BUSL-06), misuse detection (BUSL-07) and file upload (BUSL-08/09) stay manual by nature.
- WSTG-BUSL-07 step 1 (defences against application misuse) PARTLY tool-ised as a new `wstg-misuse` (`misuse.py`) + background `misuse_run.py` + Tools-tab "Misuse probe", owner request ("can step 1 be automated?"). The step has two halves: the ACTIVE, client-observable defence (rate limit / block / bot-WAF challenge) is automatable; the PASSIVE detection (logging/alerting that fires without changing the response) is not black-box observable and stays the owner interview `monitoring-answer` + server/WAF/SIEM logs (the same split as BUSL-03's server logs). The probe gathers requests with its own `gather_all` (every non-static request, ANY method incl. plain GETs - unlike `forge.gather_requests` which drops query-less GETs, because a burst of page GETs is the usual rate-limit test), takes one (`--request N`) and fires a `--burst` of it as fast as possible, flagging the first request with a defensive signal - 429/503, a Retry-After header, a 403/406 block that differs from the baseline status, an interstitial challenge-page marker (captcha/"unusual traffic"/Cloudflare/...), or a dropped connection after prior successes - as active-defence-observed at #k, else SUSPECTED-no-active-defence. `--bot-ua` additionally sends one browser-UA and one scanner-UA request and reports bot-defence-observed vs SUSPECTED-no-bot-defence. Answers grouped by status/size/body-hash; bodies never printed. MUTATING (a burst is a load test and may hit a state-changing endpoint) so it needs --agree, stays out of recon, burst capped 2..120 (default 30), load note to ramp within what the target can bear. Catalog BUSL-07 kept at 2 steps: step 1 is now "Tools button + owner interview" (active half automated, passive half + out-of-order(BUSL-06) manual), step 2 judge now also reads monitoring-answer and is told SUSPECTED-no-active-defence alone is not a fail when passive detection fired. Saved to the existing manual `misuse-defense-tests`; evidence page links the tool; new console script `wstg-misuse` in tools.yaml. Tests: `tests/test_misuse.py` (loopback no-defence / rate-limit-after-5 / bot-block apps -> no-active-defence, onset at #6 with 429/Retry-After, bot distinguished vs not, plain-GET kept in --list, --agree, --request range, bodies-not-printed) and `tests/test_misuse_run.py` (command build with request/burst/bot-ua, web page + guest 403 + agreement + bad-request guard, start/stop, add, unsaved guard, proxy env, evidence link).
- WSTG-CLNT-08 step 2 (cross-site flashing) tool-ised after the owner asked whether Flash can be found automatically from the HAR. Step 1 only grepped for URLs ending `.swf`; new `wstg-flash` (`flash.py`, static, local-files-only, whitelisted in `analysis.LOCAL_TOOLS`, wired as the step-2 auto_run `wstg-flash {ev:site-assets}/site {ev:har-browse}/items/*.har`) finds SWF more reliably - `*.swf` refs, `<param name="movie">`, `<object>`/`<embed>`, `swfobject.embedSWF` in the markup/scripts, plus from the HAR (via `har._load`) any request to `.swf` and any response with Content-Type application/x-shockwave-flash - and pulls out the dangerous embed settings allowScriptAccess/allowNetworking/allowDomain, flagging the unsafe values (always/all/*), and whether FlashVars are passed (keys only, values hidden for customer-data safety). It cannot decompile the SWF, so what the SWF does with its FlashVars stays a manual ffdec review; the embed-side settings (the main cross-site-flashing control) are automated. Expected result on a modern site: "no Flash content". Tests: `tests/test_flash.py` (object/embed/swfobject markup scan, HAR scan, unsafe vs safe-settings vs no-flash runs, flashvars values hidden). This closes CLNT-08, the one CLNT test left manual in the previous batch (it is no longer EOL-only-manual - the embed analysis is automatable even though the SWF bytecode is not).
- Browser-capture guidance consolidated, owner note ("I don't know which part is which; the main-flows walk already covers it - don't make me split the HAR"). The after-capture evidences (web-messaging-tests, xssi-tests, flash-tests, incubated-probe, session-*) all read the one shared har-browse capture; nothing needed a separate capture, only clearer wording. Added two bullets to the "While you walk" checklist on the Browser capture page (`tool_capture.html`): open every embedded/pop-up component and let it run (iframe widgets, SSO/OAuth pop-ups, Flash/SWF) for postMessage(CLNT-11)/flashing(CLNT-08)/WebSocket/CORS, and open the background data screens + `?callback=`/`?jsonp=` endpoints while logged in for XSSI(CLNT-13). The per-evidence note (`evidence.html`) that read "Needs a manual capture first" now says, when the capture exists, "Reads the shared browser capture - no separate capture for this test", and when it does not, "Needs the shared browser capture (one walk feeds every test that reads it)", pointing at the capture page's While-you-walk list. Tests updated: the two that asserted the old heading (`test_sess.py`, `test_inject_run.py`) now assert "Needs the shared browser capture".
- WSTG-CLNT-13 (cross-site script inclusion, XSSI) reworked in two parts, owner request ("automate it from the logged-in capture + clicks"). The classification was already automated (step 2 ran `wstg-har xssi` as auto_run over the HAR, deciding XSSI EXPLOITABLE/CANDIDATE from include shape + nosniff + the cross-site-auth SameSite posture). PART A: xssi-tests is no longer manual - it is now a passive automatic evidence `wstg-har xssi {ev:har-browse}` (`inputs: [har-browse]`, `after_capture: login`, light, same shape as flash/web-messaging), collected once the capture is saved and again when a newer capture makes it stale, so the SameSite/shape/nosniff verdict is saved automatically (the inline auto_run step command was dropped). PART B: new `wstg-xssi` console script (`xssi_confirm.py`, `_drive` injectable) + background `xssi_run.py` + Tools-tab "XSSI confirm" (template, web_tools routes, registry entry, evidence okbox). Candidates are the GET JS/JSON endpoints on the target host from the capture, via a new shared `har.xssi_endpoints` (factored out of `view_xssi` so the report and the confirm agree). For each endpoint it loads an attacker page on a FOREIGN origin (about:blank set_content, opaque origin -> cross-site) that pulls the endpoint in with `<script src=...>` reusing the captured session; a JSONP endpoint has its callback param rewritten to a known name the page defines (fires -> read), else after onload it diffs window globals for a new data-bearing one (read via a defined global). Verdicts: ACCEPTED (data read cross-site), executes-cross-site (ran but no read channel - read what it defines by hand), blocked (browser refused to run it cross-site: nosniff + non-script type, or the auth cookie is SameSite=Lax/Strict so none rode the include - a true pass confirmed end to end), error. The browser is the SameSite authority, so this is more reliable than the static SameSite guess. Active (pulls an authenticated endpoint cross-site), so --agree, out of recon, background like the other browser probes; adds to xssi-tests. `wstg-xssi` registered in pyproject.toml and tools.yaml (NOT a local tool - it drives a browser). step 3 is now the Tools button (was a manual PoC), step 4 judge reads the ACCEPTED/blocked confirm plus the step-2 classification. Tests: `har.xssi_endpoints` exercised via the existing view_xssi tests; injected-driver cases in `tests/test_xssi_confirm.py` (callback rewrite, host/GET candidate filter, ACCEPTED/executes/blocked/all-errors/agree/list/no-endpoint); web runner in `tests/test_xssi_run.py` (command build, page+guest 403+agree+start/stop+add+unsaved guard+proxy env+evidence link+evidence-is-auto). Remaining manual by nature: an anti-CSRF token (not a cookie) guarding the request, and a bare array literal only legacy browsers leak.
- WSTG-CLNT-11 (web messaging / postMessage) step 2 reworked in two parts, owner request ("automate it, or collect from the HAR"). PART A (HAR collection): the web-messaging-tests evidence is no longer written by hand - it is now a passive automatic evidence `wstg-pmsg {ev:har-browse}` (`inputs: [har-browse]`, `after_capture: login`, light, same shape as flash-tests/incubated-probe), collected once the browser capture is saved and again when a newer capture makes it stale. `wstg-pmsg` grew `scan_har` (reads the HAR JS/HTML response bodies via `har._body_text`, so messaging loaded after login is seen, unlike the old `wstg-pmsg {ev:site-assets}/site` which read only the unauthenticated crawl) and `scan_dom` (the `dom-*.jsonl` snapshots), keeps the static receiver UNCHECKED/checks-origin and sender wildcard/specific heuristic, and exits 4 when the roots hold nothing it can read (no HAR, snapshot, or script) so a missing capture is never "no messaging". The old auto_run step command was dropped (step 1 still greps the crawl/site-assets for the API). PART B (browser confirm): new `wstg-pmsg confirm` subcommand (`pmsg_confirm.py`, dispatched manually in `main` since an argparse subparser cannot coexist with a bare positional) + background `pmsg_run.py` + Tools-tab "postMessage confirm" (template, web_tools routes, registry entry, evidence okbox). It reuses domxss's `_pages_from_katana`/`_state_from_har`, and for each crawled page frames the target inside an attacker document on a FOREIGN opaque-null origin (a `data:` doc whose iframe loads the real origin with the captured session) and posts a unique random marker in a few shapes (a bare string and an object carrying the marker in html/cmd/message/... keys). An init script in the framed page hooks the DOM/eval sinks (innerHTML setter, document.write, eval) and counts message receivers; reading the child frame after the post gives ACCEPTED (marker reached a sink - a receiver acted on an attacker-origin message with no event.origin check), receiver-no-sink, or no-receiver. The marker is harmless and the opaque-null origin is genuinely foreign, so a receiver that validates event.origin correctly rejects it. Active (sends a foreign-origin message), so --agree, out of recon, background like the other browser probes; adds to web-messaging-tests. New tests: HAR/DOM scan + exit-4 + evidence-is-auto in `tests/test_pmsg.py`, injected-driver cases in `tests/test_pmsg_confirm.py`, web runner in `tests/test_pmsg_run.py`. A wildcard sender leaking sensitive data stays a manual read; the WSTG-CLNT-11 judge (step 3) unchanged.
- WSTG-CLNT-08 step 2: the flash-tests evidence ("Cross-site flashing tests") is no longer written by hand; at the owner's request it is searched for in the HAR. It is now a passive automatic evidence, `wstg-flash {ev:har-browse}` (`inputs: [har-browse]`, `after_capture: login`, light, the same shape as `incubated-probe`), so it is collected once the browser capture is saved and again when a newer capture makes it stale. `wstg-flash` also reads the capture's DOM snapshots (`dom-*.jsonl`), where Flash embedded by script appears, and exits 4 when the roots hold nothing it can read (no HAR, snapshot, or markup), so a missing capture is never reported as "no Flash content". The step-2 auto_run command over site-assets was dropped (step 1 still greps the crawl and site-assets for `.swf`). The SWF decompile review stays manual: the tester adds it by editing flash-tests (a new version). Tests: capture folder with a HAR, a DOM snapshot and a storage file; empty capture exits 4; catalog entry is auto/passive and reads har-browse.
- WSTG-CONF-11 step 4 (cloud storage anonymous listing/reading) tool-ised as a new `wstg-cloud` (`cloudstore.py`) + background `cloud_run.py` + Tools-tab "Cloud storage probe", owner request ("given a URL list, collect the evidence"). The tester pastes storage URLs (prefilled from the owner's cloud-storage-ownership answer); "Check the list" shows the plan without sending anything, "Probe" runs it. Per bucket/container (S3 and the S3-compatible Spaces/R2/OSS, Azure Blob, GCS XML+JSON, Oracle, r2.dev): anonymous listing, S3 `?acl`/`?policy` and GCS `/iam` read with a grant-to-everyone (and write-role) check, DANGLING on NoSuchBucket/ContainerNotFound (not Oracle: its 404 is ambiguous), and an anonymous GET of each given object with the query removed. Verdicts LISTABLE / PUBLIC-GRANT[+WRITE] / DANGLING / denied / unknown. Signed URLs are analysed offline (AWS SigV2/V4, Azure SAS incl. account SAS and write perms, GCS V2/V4, Oracle PAR): LONG-LIVED > 1 day; signature values never printed, and the saved result keeps the URL list without query strings. Scope decision (assumed, simplest): the storage hosts are the provider's, so a bucket is contacted only when its host is named in the latest cloud-storage-ownership evidence or matches the target's scope allowed_hosts, and the scope record must be valid (authorization, period); others are listed as skipped. GET only, non-mutating, no --agree; anonymous writing (step 5) stays manual. New manual evidence cloud-storage-tests (step 4 and the step-6 judge). Tests: test_cloudstore.py, test_cloud_run.py (fetch faked, no network). Dev env note: `.venv/bin/pytest` had a stale shebang from an old checkout path; `uv sync --reinstall-package pytest` fixed it. Open: custom-domain (CNAME) buckets need the provider URL in the list; a headless-browser view of what a READABLE object holds is not done.
- Remaining WSTG-CLNT active/analyser steps tool-ised in one batch, owner request ("tool-ise the remaining CLNT too"; owner chose "everything feasible", only Flash/SWF CLNT-08 left manual as EOL). Five new tools, each with the full pattern (CLI + background `_run` web module or auto_run, Tools-tab template, web_tools routes, pyproject script, catalog step update, evidence okbox, tools.yaml, tests):
  - CLNT-06 `wstg-cres` (`cres.py` + `cres_run.py`): client-side resource manipulation. Reuses domxss's `_pages_from_katana`/`Target`/`_with_payload`/`_state_from_har` to drive an attacker resource marker (`https://cresmark.test/…`, `//…`, `host/…`) from the URL fragment and each query param in a headless browser (driver injectable) and flags SUSPECTED-resource-manipulation when the page then requests the marker host (script/iframe/img src, fetch/XHR, JSONP). Marker host non-resolving (nothing fetched from a third party). Active probe -> needs --agree. Saved to resource-manipulation-tests.
  - CLNT-07 `wstg-cors` (`cors.py` + `cors_run.py`): sends safe GET requests with crafted Origins (arbitrary, null, host-substring) to every crawled endpoint and reads the CORS headers -> reflects-origin+creds / null+creds (fail), reflects-origin / wildcard (review), or ok. Reuses reflect.candidates for endpoints + the session cookie. Non-mutating (GET only) -> no --agree; the run module's command and web start omit the agreement gate. Saved to cors-tests.
  - CLNT-09 `wstg-clickjack` (`clickjack.py` + `clickjack_run.py`): confirms the step-1/2 header verdict by framing each crawled page in a cross-origin PoC in a headless browser (driver injectable) -> FRAMED / framing-denied, catching CSP frame-ancestors and JS frame-busting a header grep cannot; prints the PoC HTML for each FRAMED page. Non-mutating (loads pages read-only). The state-changing-action judgement stays manual (step 4). Saved to clickjacking-tests.
  - CLNT-10 `wstg-ws` (`ws.py` + `ws_run.py`): finds ws(s):// endpoints on the base host in site-assets and drives the handshake with a forged Origin via a raw socket/TLS `_handshake` (injectable; a loopback 101 server tests the real one) -> insecure-transport (ws://), no-origin-check (101 to a forged Origin = cross-site WebSocket hijacking), handshake-no-auth. Sends no WS message; non-mutating. Per-message authorization stays a manual DevTools test. Saved to websocket-tests.
  - CLNT-11 `wstg-pmsg` (`pmsg.py`): static postMessage analyser over the collected scripts (local files only) - flags message receivers with no visible `event.origin` validation (the handler window is bounded by the NEXT receiver so an adjacent check cannot leak in) and senders with targetOrigin `"*"`. Whitelisted in `analysis.LOCAL_TOOLS` and wired as the CLNT-11 step-2 auto_run command (`wstg-pmsg {ev:site-assets}/site`); the cross-origin send confirmation stays manual in web-messaging-tests. Prints code snippets (script source, not customer data).
  Already-done CLNT: 01/02 (wstg-domxss), 03 (wstg-htmli), 04 (wstg-redir), 05 (wstg-cssi), 13 (wstg-har xssi). Tests: test_{cres,cres_run,cors,cors_run,ws,ws_run,clickjack,clickjack_run,pmsg}.py. A test subtlety pinned down earlier for pmsg: an origin check in the next handler must not count for the current one (window bounding).
- WSTG-CLNT-05 step 2 (CSS injection) tool-ised as a new `wstg-cssi` (`cssi.py`) + background `cssi_run.py` + Tools-tab "CSS injection probe", owner request ("tool-ise step 2 too"). Reuses `wstg-htmli`'s input enumeration (`htmli.form_candidates`/`_submit_field`/`_get_url`/`_TEXT_TYPES`, GET params from `reflect.candidates`, the logged-in session via `reflect._cookie_for`). Per GET parameter and crawled POST form field it sends three CSS payloads - a style-attribute break-out `red;background:url(//cssmark.test/MARK)`, a style-block rule `}#MARKx{background:url(...)}`, and an attribute-selector exfil rule `x[a^="MARK"]{...}` - and classifies by WHERE the marker lands in the RAW response via `style_context()` (a `<style>...</style>` block regex, or an unclosed `style="`/`style='` attribute within a 1200-char look-back): injected (the raw CSS needle survived un-encoded inside a style context = CSS injection), escaped (the marker reached a style context but the CSS-significant chars `(){};` were neutralised), not-in-style (reflected outside any style context = HTML injection, CLNT-03), or not-reflected; reports SUSPECTED-css-injection when any input is injected. KEY POINT the tests pin down: HTML-escaping alone (`&lt;`/`&gt;`/`&quot;`) does NOT stop CSS injection in a `style=` attribute because `;`/`(`/`)` are not HTML-special - a safe app must strip/encode the CSS-structural chars. Real value exfiltration is OUT-OF-BAND (needs a collaborator host for the background request) so that PoC stays manual; the marker host `cssmark.test` is a non-resolving documentation name and is never fetched; only the base host is contacted. MUTATING (injecting into a form submits it) so it needs --agree and stays out of recon. No browser step (CLNT-05 step 3 is the AI judge, not a render confirm). Catalog CLNT-05 step 2 now points at the Tools button and spells out the manual OOB exfil PoC; step 1 (auto_run grep for style sinks) and step 3 (judge) unchanged. Saved to the existing manual `css-injection-tests`; evidence okbox points at the tool; new console script `wstg-cssi` in tools.yaml. Tests: `tests/test_cssi.py` (style_context + classify units incl. the html-escape-is-not-enough case; loopback style-attr/escaped-strip/html-body apps -> injected+SUSPECTED / escaped / not-in-style; --agree and --all guards) and `tests/test_cssi_run.py` (command build, web page + guest 403 + agreement, start/stop, add, unsaved guard, proxy env, evidence link).
- WSTG-CLNT-03 step 2-3 (HTML injection) tool-ised as a new `wstg-htmli` (`htmli.py`) + background `htmli_run.py` + Tools-tab "HTML injection probe", owner request ("can step 2 be automated?"); owner chose "step 2 + step 3". Supersedes the earlier "wired to reflection-check" note (that only covered GET params at the char level): `wstg-reflect` sends single chars `< " ' >` and judges encoding; this sends REAL markup - `<h1>clnt3mark+rand</h1>`, an attribute break-out `"><h1>...`, a content-spoofing `<a href="//example.test/...">` - into each GET parameter (from `reflect.candidates`) AND each crawled POST form field (reusing `busl._parse`/`_iter_response_files`/`_valid`, keeping text-type fields), reusing the logged-in session (`reflect._cookie_for`). Per input it classifies on the RAW response: interpreted (the raw-tag needle is present), escaped (the marker is present with `&lt;`/`&quot;`-style encoding nearby), filtered (marker present, tags stripped), or not-reflected; the run reports SUSPECTED-html-injection when any GET input is interpreted. Step 3 (`--confirm`): for each interpreted GET case it reloads the URL with a `<h1 id=MARKID>` payload in a headless Chromium (reusing `domxss._state_from_har` for the session; `_drive_render` evaluates `!!document.getElementById(MARKID)`, driver injected in tests so CI needs no browser) and reports RENDERED when the injected element is a real DOM node; form POST render-confirm stays manual. MUTATING (injecting into a form submits it) so it needs --agree and stays out of recon; only the base host is contacted. Catalog CLNT-03 step 2 now points at the Tools button (reflection-check still referenced for the char-level view; uncrawled inputs and attribute/script-context and a crafted fake login form stay manual), step 3 notes --confirm auto-renders GET cases and keeps the screenshot manual; steps 1 (auto_run grep) and 4 (judge) unchanged. For --confirm the web command passes `--proxy` from `WSTG_HTTP_PROXY` so the browser is actually proxied. Saved to the existing manual `html-injection-tests`; evidence page okbox now points at the tool; new console script `wstg-htmli` in tools.yaml. Tests: `tests/test_htmli.py` (classify unit; loopback reflect-unencoded vs escape apps -> interpreted/SUSPECTED vs escaped/safe; --confirm with an injected driver sets RENDERED and puts the markid in the URL; --agree and --all guards) and `tests/test_htmli_run.py` (command build with confirm + browser --proxy, web page + guest 403 + agreement, start/stop, add, unsaved guard, proxy env, evidence link).
- WSTG-CLNT-03 step 2 (HTML injection), originally, was wired to the existing reflection-check (WSTG-INPV-01, wstg-reflect) rather than a new tool: step 2 now lists reflection-check as evidence and its operation says to treat each REFLECTED-UNENCODED parameter as an interpreted HTML-injection candidate and only hand-test what reflection-check did not cover; the html-injection-tests evidence page shows an "already mostly automated" okbox pointing at reflection-check. Part of the ERRH/CRYP/BUSL/CLNT automation batch (A=ERRH-01, B=CLNT-04, C=CLNT-01/02, D=BUSL-01; CRYP-01..04 were already heavily auto; the remaining BUSL/CLNT tests stay manual by nature: integrity, timing(existing tool), use-count/race, workflow order, misuse detection, file upload, CSS/resource/Flash/WebSocket/postMessage, and PoC/source-review steps).
- Browser capture can attach to a Chrome the tester started themselves (`wstg capture --cdp http://127.0.0.1:9222`, and the "Attach to your own Chrome" box on the Tools-tab capture form), owner request after the launched-Chromium window could no longer log in (reCAPTCHA refuses the automated browser: `navigator.webdriver=true`, `--enable-automation`). The attach path connects to an ordinary Chrome the tester runs with `--remote-debugging-port` (their profile, webdriver false), so the login goes through and bot checks see a normal browser. Playwright's HAR recorder is a context-creation option and cannot be bolted onto the tester's already-open context, so the HAR is assembled from the browser's network events (`capture.HarBuilder`/`_har_entry`: one HAR 1.2 entry per Playwright Response - request method/url/query/post, response status/headers/Set-Cookie, only the bodies the analysis reads are kept - text for HTML/JSON/XML/JS/CSS/text within a shared ~20 MB budget, binary bodies (images/fonts/media) recorded by size only - so the HAR stays under the 45 MB evidence limit; redirects whose body is unavailable are skipped, not fatal). As a backstop for either path (above all the launch path, whose Playwright recorder embeds every binary body), `record_session` slims a HAR that is still over the limit with `har.slim` instead of failing. DOM snapshots (`page.content()`) and the storage state (`context.storage_state()`) are taken over CDP as on the launch path, so coverage is unchanged (unlike importing a DevTools HAR, which carries no post-JS DOM and no storage state). `browser.close()` only detaches the CDP connection and leaves the tester's Chrome running. Scope is checked exactly as before (start host/port in scope; contacted out-of-scope hosts flagged). The CDP URL is validated in the web route (`http(s)://host[:port]`). `--headless`/`--proxy` are ignored on this path (the tester's browser is already headful with its own proxy). Wiring: `capture._drive_cdp` (chosen in `cli.cmd_capture` when `--cdp` is given, wrapped the same way for `--stop-file`), `capture_run.command`/`start` thread `cdp` through, `tool_capture_start` reads/validates the `cdp` form field and audits it, `tool_capture.html` adds the collapsible attach box. Tests: `tests/test_capture.py` (HarBuilder builds a loadable HAR - text body searchable, Set-Cookie survives, binary kept base64, redirect tolerated; empty = no file so the caller reports "no HAR"; CLI `--cdp` drives the attach path and stores har-browse) and `tests/test_capture_run.py` (command includes `--cdp`; web start passes `cdp` through; a bad attach URL is refused before starting). Not done / optional follow-ups: external binaries that resolve the name themselves (curl/ffuf/nikto) are unaffected (they are not part of the capture); the launch-path fingerprint (option B/B': `launch_persistent_context(channel="chrome", ignore_default_args=["--enable-automation"])`) was left as a possible lower-effort fallback but not implemented since the attach path is the reliable one.
- Browser capture can now open its own ordinary Chrome and attach to it, so the tester need not start Chrome by hand (owner request: "can the button launch chrome --remote-debugging-port and attach?"). `capture._launch_chrome_and_attach` finds a Chrome/Chromium (`find_chrome`, WSTG_CHROME or PATH), launches it directly with `subprocess.Popen` (NOT through Playwright, so no `--enable-automation`/webdriver - the reCAPTCHA-avoidance property is kept) with `--remote-debugging-port=0` and a persistent `--user-data-dir` (WSTG_CHROME_PROFILE, default `$HOME/.wstg-chrome`, which warms logins/history across captures), waits for the port Chrome writes to the profile's `DevToolsActivePort` file (`_wait_devtools_port`), then reuses `_drive_cdp` to attach and record. Because we started this Chrome we terminate it on finish (unlike `--cdp`, which leaves the tester's own Chrome running). CLI `wstg capture --launch-chrome`; config `chrome`/`chrome_profile` (WSTG_CHROME/WSTG_CHROME_PROFILE); `capture_run.command`/`start` thread `launch_chrome` through (an explicit `--cdp` takes precedence); the Tools-tab capture form's "Having trouble logging in?" box offers a checkbox "Open a real Chrome for me" (launch) and an advanced attach-URL field (cdp). Tests: `tests/test_capture.py` (find_chrome picks a binary / explains when missing; `_wait_devtools_port` reads the chosen port and fails if Chrome exits; `_launch_chrome_and_attach` launches with the profile/debug-port and no automation flag, attaches to the DevToolsActivePort it reads, and terminates the Chrome it started) and `tests/test_capture_run.py` (command includes `--launch-chrome`, cdp precedence; web start passes `launch_chrome`).
- The real-Chrome attach is now the DEFAULT capture browser (owner: "why isn't it the default?"), with two safeguards that answered the reasons it was opt-in: (1) `capture.profile_for(cfg, target, role)` gives each target+role its own persistent profile under WSTG_CHROME_PROFILE (default `$HOME/.wstg-chrome`), so a warm login never bleeds from one target or role into another and two targets never collide on one user-data-dir; (2) `capture._launch_or_fallback` launches the real Chrome when one is installed (WSTG_CHROME or PATH) and otherwise falls back to Playwright's built-in browser, so a host without Chrome still captures. `wstg capture` defaults to `_launch_or_fallback`; `--no-launch-chrome` opts out to the built-in browser; `--cdp URL` still attaches to a Chrome started elsewhere (and takes precedence). `capture_run.command`/`start` now carry a `builtin` opt-out (default = real Chrome) instead of a launch flag; the Tools-tab form leads with a note that it uses a real Chrome and a "Browser options" box with a "Use the built-in browser instead" checkbox. Tests updated: `profile_for` is per target+role; `_launch_or_fallback` uses the built-in browser when `find_chrome` fails and the real one when it succeeds; command defaults to real Chrome with a `--no-launch-chrome` opt-out and cdp precedence; the web start passes `builtin`; the stop-file CLI test pins `--no-launch-chrome` so it stays deterministic on a host that does have Chrome.
- Fixed the attach capture failing to connect when an HTTP proxy is configured (owner: Chrome launched but the capture stopped at "attaching" and never navigated; with --cdp the error was "Unexpected status 503 when connecting to http://127.0.0.1:PORT/json/version"). A 503 (or a connection refused at the proxy's address) on a loopback URL is the tell: Playwright's CDP discovery request `GET http://127.0.0.1:PORT/json/version` was being sent through http_proxy/https_proxy, which cannot reach the loopback debug port. `capture._bypass_proxy_for_loopback` (called at the top of `_drive_cdp`, so it covers both the launch-and-attach default and --cdp) adds 127.0.0.1/localhost/::1 to no_proxy/NO_PROXY before connecting. Reproduced with a bogus proxy set: without the fix connect_over_cdp hits the proxy and the attach fails at "attaching"; with it the attach, navigation and HAR recording succeed. Test: `test_bypass_proxy_for_loopback_keeps_the_debug_port_off_the_proxy`. Not reCAPTCHA after all - a proxy-bypass bug.
- Confirmed the remaining login failure was a cold profile, not CDP: a plain Chrome on a brand-new --user-data-dir (no tool, no CDP) also failed the site's bot check, and the same profile passed on a second try once it had some history/cookies and a Google sign-in. The web capture then still failed where the CLI succeeded, because the web form defaults to role "user" so it used `.../<target>-user` (a different, cold per-role profile) while the warmed one was the role-less `.../<target>`. Added a warm-up path so each per-(target,role) profile can be warmed once without recording: `capture.warm_up_profile` launches the profile's Chrome (no debug port, no CDP, no HAR) and returns when the tester closes the window (or, from the web, on the stop file); `wstg capture TARGET [--role R] --warm-up`; `capture_run.command`/`start` carry `warm_up`; a `/tools/capture/warmup` route and a "Warm up / sign in" button on the capture form (submits the selected role via formaction), with a note explaining the first-run warm-up per role. Tests: `warm_up_profile` opens the profile Chrome with no debug port and records nothing; the CLI `--warm-up` targets the role's profile and skips record_session; the command includes `--warm-up` and the web warmup route passes `warm_up`/role. Operational notes in CLAUDE.md/README: warm each role once, and close the warm-up Chrome before capturing (one process per user-data-dir). (GPU/WebGL is blocklisted on a WSL2 Kali, which weakens the fingerprint, but it affects the tester's own working Chrome on the same host equally, so profile warmth is the deciding factor.)
- Merged warm-up into one button and made it automatic, and fixed the warm-up proxy (owner: the warm-up browser could not reach the target - ERR_CONNECTION_TIMED_OUT - because it was missing the proxy the capture uses; and asked to combine warm-up with the run and auto-detect when it is needed). `warm_up_profile` now takes the same `proxy` as the capture (adds `--proxy-server`) and writes a `.wstg-warmed` marker on completion; `profile_warmed`/`mark_warmed` record it. `wstg capture` (the default launch path) now, when the per-(target,role) profile is cold (no marker), opens it once for warm-up with no recording (window-close advances to recording; the web stop file is not consumed during warm-up), then records - one button. `--no-warm-up` skips it; the explicit `--warm-up` (warm only) stays. Removed the separate web "Warm up / sign in" button, its route and the capture_run warm_up plumbing; the capture form note now explains the automatic first-run warm-up. Tests: marker roundtrip; the CLI auto-warms a cold profile then records, skips when warm, and skips with --no-warm-up; warm-up passes the proxy and marks the profile.
- Added `wstg strix-brief TARGET [--tag NAME] [--mode blackbox|greybox] [--scrub] [--anonymize] [--extra TERM]` (`src/wstg/strixbrief.py`), which turns the collected reconnaissance into inputs for Strix (github.com/usestrix/strix), an autonomous AI pentester, so a Strix run tests the attack surface already mapped here instead of re-crawling it, and knows what was judged. It writes three files to `<evidence>/<target>/_ai/strix/`: `instruction.md` (for Strix `--instruction-file`), `surface.txt` (for `--workspace-file`, read-only data) and `README.md` (how to run). The briefing is assembled from the selected tag's evidence: the scope record (authorization reference, validity window, in-scope hosts/ports — stated as a DO-NOT-EXCEED section, with a warning when no authorization is set); target type and the tag's run conditions/origin; a short fingerprint excerpt (whatweb/wappalyzer/framework-paths stdout) and WAF/CDN state (wafw00f stdout plus the list of evidence recorded `blocked`); the mapped attack surface via `inject.gather` over katana-crawl/har-browse/hidden-params/zap-report (deduplicated to `METHOD path-template?param-names` — VALUES ARE DROPPED so no captured data leaves with the briefing); recorded findings (title/severity/status/kind) and the tests already judged pass/fail (from `targets.verdicts` + `targets.status`), so Strix is told to build a PoC for the fails and deprioritise the passes; a focus section and the OWASP Top 10; and, in `--mode greybox`, a Credentials section for the operator to fill in (no live session cookies are ever embedded). The briefing is ADVISORY, not a safety control: Strix runs its own active attacks outside this project's scope check / mutating-consent / approved-plan gating, which the README states, and a WAF/CDN-blocked request is still never a pass. Everything written goes to Strix's external LLM, so `--scrub` redacts secret-looking values and `--anonymize` applies the project anonymizer (`ai_files.build_mapping`, map kept in `_ai/anon-map.json`, never shared) to both files. Tests in `tests/test_strixbrief.py` cover the scope/tech/surface/assessed sections, the missing-authorization warning, the greybox credentials section, file writing, anonymization (domain replaced, map written) and scrub. No new dependency or console script; CLI command `strix-brief` registered in `cli.py`.
