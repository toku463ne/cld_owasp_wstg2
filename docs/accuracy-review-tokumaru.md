# Accuracy review against "体系的に学ぶ 安全なWebアプリケーションの作り方" (Tokumaru, 2nd ed.)

Source reviewed: `book/tokumaru.txt` (OCR). This is a reference text, not a spec; nothing from it
is copied into the catalog verbatim. The goal was to find places where the book states a **precise
detection or pass/fail condition** that our WSTG scenarios (`catalog/wstg/*.yaml`) or active probes
(`src/wstg/*.py`) do not yet encode.

## Headline

The catalog is already strong and current. Most of the book's precision is **already present** — e.g.
INPV-01 names every reflection context, SESS-03 already requires reissue-on-login *and* rejection of a
pre-login id, SESS-05 reasons about SameSite/CORS/method, ATHZ-01 already lists `../`, `..\`, `%2e%2e%2f`,
double-encoding, `....//`, trailing extension and null byte, ATHN-07 is NIST-SP800-63-aligned, and IDNT-04
compares message/status/size/time. So this is a list of **targeted refinements and a few genuine gaps**,
ordered by confidence and effort — not a rewrite.

Each item: **Book basis** (chapter/section) · **Current state** · **Proposed change** (file/field) · **Priority**.

---

## A. High-confidence, concrete (small code changes) — DONE

Implemented: `cmd` pack gained `&& || newline`; `crlf` pack now tries CRLF/LF-only/CR-only/
continuation and names the shape; `openredir` adds `\` and `\\`; `traversal` adds overlong
UTF-8; and INPV-12/15, CLNT-04, ATHZ-01 criteria/steps updated (argument injection and the
whitelist substring/suffix bypass noted as manual). All 926 tests pass.

### A1. INPV-12 OS command — add argument/option injection and `&&`/`||`/newline
- **Book** §4.11 (OS command injection). Two distinct vectors: shell metacharacters, **and** option
  injection — a value that becomes a command argument and starts with `-` injects options even with **no
  separator** (`find -exec`, `grep`), fixed with the `--` end-of-options separator.
- **Current** `inject.py` `cmd` pack (line ~124) sends only separators: `; sleep 5`, `| sleep 5`,
  `& sleep 5`, `$(sleep 5)`, `` `sleep 5` ``, `; ping -c 5 127.0.0.1`, `& timeout /t 5`.
- **Change** add to the `cmd` pack: a leading-`-` option-injection probe (e.g. a value like
  `--help` / `-o` into file-name-like params, judged by a changed response), `&&`/`||` chaining, and a
  newline (`%0A`) variant. Mention `--` as the fix in the INPV-12 criteria. `inject.py`, `catalog/wstg/WSTG-INPV-12.yaml`.
- **Priority** High / small.

### A2. CLNT-04 open redirect — backslash-only variants
- **Book** §4.7 (open redirect). Enumerated front-end check failures and bypasses: `//host`
  (network-path), `\host` / `\/\/` (browsers fold `\`→`/`), whitelist **substring** (`http://trap.example.com/allowed.example`),
  whitelist **suffix** (`http://allowed.example.evil.com`), and a `^https?://allowed/` check with no `\A`
  anchor. The two necessary conditions are AND-ed (external-settable target *and* no domain check).
- **Current** `openredir.py` `_PAYLOADS` has `//m`, `https://m`, `https:m`, `/\m`, `/%2f%2f m`, `////m`.
- **Change** add `\m` and `\\m` (pure backslash, no leading slash). The substring/suffix whitelist
  bypasses need the allowed host, which the probe can't know generically — add them as a **manual** sub-step
  in the CLNT-04 steps instead. `openredir.py`, `catalog/wstg/WSTG-CLNT-04.yaml`.
- **Priority** High / small.

### A3. ATHZ-01 directory traversal — overlong/invalid UTF-8
- **Book** §6 (charset). Overlong UTF-8 `%C0%AF` decodes to `/` and slips past `/`-based checks
  (IIS MS00-057, Nimda); a half lead byte is also a bypass. This is a traversal/validation bypass distinct
  from the plain `%2e%2e%2f` already covered.
- **Current** ATHZ-01 FAIL lists `../`, `..\`, `%2e%2e%2f`, double-encoded `%252e`, `....//`, trailing
  extension, null byte — but not overlong UTF-8.
- **Change** add `%c0%ae%c0%ae%c0%af` (overlong `../`) and a half-lead-byte variant to `traversal.py`
  payloads; add overlong UTF-8 to the ATHZ-01 FAIL list. `traversal.py`, `catalog/wstg/WSTG-ATHZ-01.yaml`.
- **Priority** High / small.

### A4. INPV-15 response splitting — LF-only / CR-only / continuation line
- **Book** §4.7 (HTTP header injection). Platforms have historically checked only LF (0x0A) and not CR
  (0x0D); a header **continuation line** (leading whitespace on the next line) was a separate bypass; some
  browsers acted on CR-only injection. So CRLF alone under-tests.
- **Current** INPV-15 tries "CRLF response splitting".
- **Change** in the splitting probe, send `%0D%0A`, `%0A` alone, `%0D` alone, and a continuation-line
  payload, and report which the server passes through. Note cache poisoning as the high-impact outcome
  (already implied). (splitting probe file), `catalog/wstg/WSTG-INPV-15.yaml`.
- **Priority** High / small.

---

## B. Medium (needs a probe read or a small design step) — DONE

Implemented: `reflect.py` now flags an unquoted-attribute value as risky even when every
HTML metacharacter is encoded (a space injects an event handler), and reports a
URL-SCHEME-SINK when a value begins a URL-bearing attribute (`javascript:`/`data:` runs
without a metacharacter); `wstg-har xss-headers` now counts non-UTF-8 charsets and explains
the missing-charset UTF-7 sniffing and Shift_JIS lead-byte risks (B2 was already partly
present). INPV-01 step text, BUSL-08/09 (double extension, served-as-HTML download, SVG/PDF
FormCalc specimens, store-outside-web-root pass condition) and INPV-10 (exact CRLF/body/MIME
payloads + the mail()/mb_send_mail 5th-arg → OS-command note) criteria/steps updated. The
Shift_JIS lead-byte reflection payload stays a manual check (non-UTF-8 pages only). All tests pass.

### B1. INPV-01/02 XSS — unquoted-attribute, URL-scheme, script-element contexts; Shift_JIS lead byte
- **Book** §4.3 (XSS basic + advanced) and §6 (charset). Precise context list: element content, quoted
  attribute, **unquoted attribute** (a space alone breaks out — no `<` or `"` needed, e.g. `1 onmouseover=...`),
  event handler (JS string literal inside an attribute), **script-element** string literal, and URL-bearing
  attributes where `javascript:` / `data:` / `vbscript:` runs without any HTML metacharacter. Plus the
  Shift_JIS **"5C" / lead-byte** issue: on a non-UTF-8 page a lead byte (`%82`) swallows the following `"`,
  breaking out of an attribute **even after htmlspecialchars** when the internal encoding is wrong.
- **Current** INPV-01 already names "HTML body, attribute, JavaScript, URL" and event-handler bypasses;
  step 3 already checks the charset declaration.
- **Change** confirm `reflect.py` / `htmli.py` classify (a) unquoted-attribute breakout and (b) the
  `javascript:`/`data:` URL-scheme sink as their own verdicts; if not, add them. For non-UTF-8 responses add a
  lead-byte-before-quote payload (`%82"`). Keep as a check-then-implement item. `reflect.py`, `htmli.py`.
- **Priority** Medium.

### B2. Cross-cutting — response charset declaration
- **Book** §6.5. A response that does not declare a charset (or declares one the browser can't match)
  can be sniffed as **UTF-7**, enabling XSS; the book also says auto-detection must be off and UTF-8 declared
  end to end.
- **Current** INPV-01/02 step 3 checks "CSP, nosniff, charset" on the confirmed page only.
- **Change** add a passive check over the HAR/crawl: flag HTML responses with **no** `charset` in
  `Content-Type` (and non-UTF-8 charsets as context), feeding INPV-01/02 step 3. Could also surface under a
  CONF response-header check. (reflect step-3 input or a small HAR view in `har.py`).
- **Priority** Medium.

### B3. BUSL-08/09 file upload — content-type confusion, double extension, SVG, PDF FormCalc
- **Book** §4.12. Beyond extension+content validation: (1) a file **served back as `text/html`** runs as
  stored XSS on download; (2) **double extensions** (`shell.php.jpg`, `img.jpg.php`) defeat naive extension
  checks; (3) **SVG with `<script>`** executes when viewed; (4) **PDF FormCalc** (Adobe) runs script — a
  Tokumaru-specific topic; (5) the root fix is **store outside the web root and serve via a script** with a
  forced non-HTML content type.
- **Current** BUSL-08 = extension + magic bytes; BUSL-09 = webshell execution + EICAR + isolation.
- **Change** add explicit sub-steps/criteria: double-extension bypass and content-type-on-download
  confusion (BUSL-08); SVG-with-script and PDF-FormCalc specimens, and "stored outside web root / served via
  script / forced download content-type" as the pass condition (BUSL-09). `catalog/wstg/WSTG-BUSL-08.yaml`, `-09.yaml`.
- **Priority** Medium.

### B4. INPV-10 mail header injection — sharper payloads + mail()/mb_send_mail 5th-arg note
- **Book** §4.9. Structurally identical to HTTP header injection: CRLF into an address/subject adds
  `Bcc:`/`Cc:`/`Reply-To:`; a blank line then text forges the **body**; MIME `multipart/mixed` adds an
  **attachment**. Separately, PHP `mail()`/`mb_send_mail()` 5th arg (`additional_params`) reaching user input
  → **OS command injection** (PHPMailer CVE-2016-10033).
- **Current** INPV-10 is manual with generic "inject CRLF and mail headers".
- **Change** give exact payloads in the step (`%0D%0ABcc: ...`, blank-line body, a MIME attachment shape)
  and add the `mail()`/`mb_send_mail` 5th-arg → OS-command note to the judge. Stays manual (confirming the
  extra header needs a mail sink). `catalog/wstg/WSTG-INPV-10.yaml`.
- **Priority** Medium.

---

## C. Guidance / judgment (criteria & step text, no probe) — DONE

Implemented (text only): ATHN-03 now notes that per-name lockout does not stop reverse
brute force / spray / credential stuffing / joe accounts (note + judge); ATHZ-03/04 note
that a role or object reference may ride a POST hidden field or cookie, that hiding a menu
is not an authz check (reach admin pages by name-guessing), and to judge against a
role x function matrix; SESS-02 notes Secure protects cookie integrity (overwrite over
HTTP), enabling fixation even for a cookie-only session, cross-linking SESS-03.

### C1. ATHN-03 lockout — name the attacks simple lockout does NOT stop
- **Book** §5.1.2. Per-ID lockout stops classic brute force/dictionary but **not**: reverse brute force
  (fix password, vary id), **password spray** (few common passwords across many ids), **credential stuffing**
  (leaked id/password lists), or **joe accounts** (id == password). Countermeasures: active password policy
  (reject joe/dictionary), **login-failure-rate monitoring**, 2FA. Lockout tuning: ~10 tries, 30-min or
  admin release, notify user+admin, clear on success.
- **Current** ATHN-03 covers brute force and the lockout-as-DoS trap well, but doesn't name spray/
  reverse-brute/stuffing/joe.
- **Change** add these to the ATHN-03 overview/criteria so the judge doesn't pass a site that only has
  per-ID lockout. `catalog/wstg/WSTG-ATHN-03.yaml` (and cross-link ATHN-07, IDNT-04).
- **Priority** Medium / text-only.

### C2. ATHZ-03/04 — role×resource matrix, and references in POST hidden fields & cookies
- **Book** §5.3. Four failure patterns: (1) missing auth check on a page reachable by URL; (2) **IDOR**
  via resource id — and the id can be in a **query, POST hidden field, or cookie**, not just the URL; (3) menu
  show/hide only (admin page reached by guessing `b001.php`, `admin`/`root` names, a remembered URL, or OSS
  source); (4) privilege flag held in a **cookie/hidden field** (`usertype=admin`). The correct basis is a
  **权限 matrix** (role × function/resource) held in session variables, checked right before the operation.
- **Current** ATHZ-03/04 already cover role in param/cookie/JWT and ids as id/filename/path across methods.
- **Change** add, as steps/guidance: build a role×resource matrix as the judging reference, and
  explicitly test ids/privilege flags carried in **POST hidden fields and cookies**, plus admin-page
  discovery by name-guessing/remembered-URL. `catalog/wstg/WSTG-ATHZ-03.yaml`, `-04.yaml`.
- **Priority** Medium / text-only.

### C3. SESS-02 ↔ SESS-03 — cookie integrity angle of the Secure attribute
- **Book** §4.6. Even on a fully-HTTPS site, without `Secure` a network attacker can **set** the cookie
  over plain HTTP and it is then used on HTTPS — i.e. Secure protects cookie **integrity/overwrite**, not just
  confidentiality, and a missing Secure enables **session fixation** even when the id lives only in a cookie.
- **Current** SESS-02 frames Secure as "cannot be stolen over plain HTTP" (confidentiality only).
- **Change** add the overwrite/fixation rationale to SESS-02 and cross-link SESS-03 (so "cookie-only ⇒
  not fixable" is not assumed). `catalog/wstg/WSTG-SESS-02.yaml`.
- **Priority** Low / text-only.

---

## D. Deep read of §4.14–4.17 (against the Kindle screenshots) — DONE

Read the original screenshots for §4.14 (structured data: eval/deserialization/XXE), §4.15
(race/cache), §4.16 (Web API: JSON/JSONP/CORS/response headers) and §4.17 (client-side:
postMessage, Web Storage, DOM open redirect). The probes already cover the automated parts
(`inject.py` eval, `xxe.py`, `timing.py` race, `cors.py`, `xssi`, `pmsg.py`, `domxss.py`);
CORS reflected-origin+creds/null/wildcard, postMessage origin/targetOrigin, and Web Storage
token storage are all already precise. Added (text only):
- **INPV-07 (XXE)**: the `php://filter/read=convert.base64-encode/resource=...` wrapper
  (returns non-well-formed content base64) as a manual variant; defence note (Java
  disallow-doctype-decl, PHP libxml >= 2.9, or JSON + Content-Type check).
- **INPV-01**: a JSON/API response is an XSS sink when served as text/html or sniffed without
  nosniff — fix is application/json + nosniff + escaping < > in the JSON (JSON_HEX_TAG etc.).
- **CLNT-04**: the client-side fragment (#...) → location.href redirect, and that a scheme
  check (^https?://) blocks a javascript DOM-XSS but still allows an external host.
No code change was warranted; the deserialization, race, cache, CORS, postMessage and
Web-Storage conditions are already covered by the existing probes and criteria.

---

## Suggested order

1. A1–A4 (small, high-confidence probe/payload additions).
2. B1–B2 (XSS context + charset — verify the probes first).
3. C1–C3 (criteria/step text; no code).
4. B3–B4 (upload + mail step detail).
5. D (deep-read §4.14–4.17, then decide).
