"""AI prompt for one WSTG test on one target (copied to the clipboard).

It holds the criteria, the steps with the tester's verdicts and the commands,
excerpts of the collected evidence, and the existing findings, and asks for a
verdict per step and CVSS vectors for failures, and to end with a JSON
block that `ai_review.py` imports back.

Excerpts: text items and small text files are included (each cut at
PER_FILE chars, the whole prompt at TOTAL chars). Images are listed by
caption. HAR files and browser storage-state files are summarized without values
(cookies and tokens removed). The output of an auto-run command that reads HAR
files is left out for the same reason, unless the command is a single `wstg-har`
view, which masks every value by design. Outputs of other auto-run commands
(`auto_run: true`) are included.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import catalog as catmod
from . import edge
from . import evidence as evmod
from . import har as harmod
from . import tags as tagmod

PER_FILE = 6000
TOTAL = 60000
TEXT_SUFFIXES = (".txt", ".json", ".xml", ".html", ".htm", ".csv", ".md", ".log", ".js", ".tsv", ".yaml")


HAR_LINES = 400
# A step command that is one `wstg-har` view and nothing else (no pipe or chaining):
# its output masks every value, so it can go into the prompt.
_WSTG_HAR_ONLY_RE = re.compile(r"^\s*wstg-har\s+[a-z-]+(\s+[^|;&<>`$()]+)?\s*$")


def masked_har_view(command: str) -> bool:
    return bool(_WSTG_HAR_ONLY_RE.match(command or ""))


def storage_summary(state: dict) -> list[str]:
    """A Playwright storage state without values: cookie names with their flags, and the
    localStorage keys per origin (values masked, token-like keys flagged)."""
    out = []
    for c in state.get("cookies") or []:
        flags = [f for f, on in (("Secure", c.get("secure")), ("HttpOnly", c.get("httpOnly"))) if on]
        if c.get("sameSite"):
            flags.append(f"SameSite={c.get('sameSite')}")
        out.append(f"cookie {c.get('name', '')} (domain {c.get('domain', '')}, path {c.get('path', '')})"
                   f" {', '.join(flags) or 'no flags'}")
    for o in state.get("origins") or []:
        for item in o.get("localStorage") or []:
            n, v = str(item.get("name", "")), str(item.get("value", ""))
            sensitive = (harmod._TOKEN_RE.search(n) or harmod._SESSION_COOKIE_RE.search(n)
                         or harmod._CREDENTIAL_RE.match(n) or harmod._looks_token(v))
            out.append(f"localStorage {o.get('origin', '')} {n} = {harmod._mask(v)}"
                       + ("  <= SENSITIVE (token/credential stored client-side)" if sensitive else ""))
    return out or ["(no cookies or localStorage)"]


# A HAR is one JSON object, so it must be parsed whole; cap the size we attempt and cache the
# distinct-request lines per file version, so a prompt built for many tests (each referencing the
# same har-browse capture) parses it once, not once per test.
HAR_MAX_BYTES = 64 * 1024 * 1024
_har_lines_cache: dict[tuple, list[str]] = {}


def _har_lines(path) -> list[str]:
    """All distinct request lines of a HAR (no budget truncation), cached by path+mtime+size."""
    try:
        st = path.stat()
    except OSError:
        return ["(not a readable HAR file)"]
    if st.st_size > HAR_MAX_BYTES:
        return [f"(HAR too large to summarize inline: {st.st_size // (1024 * 1024)} MB,"
                f" over {HAR_MAX_BYTES // (1024 * 1024)} MB)"]
    key = (str(path), st.st_mtime_ns, st.st_size)
    cached = _har_lines_cache.get(key)
    if cached is not None:
        return cached
    try:
        entries = json.loads(path.read_text(errors="replace"))["log"]["entries"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["(not a readable HAR file)"]
    seen, out = set(), []
    for e in entries:
        try:
            req, res = e.get("request") or {}, e.get("response") or {}
            url = str(req.get("url", ""))
            base, _, query = url.partition("?")
            names = [p.split("=", 1)[0] for p in query.split("&") if p] if query else []
            line = f"{req.get('method', '?')} {base}" + (f"?{'&'.join(n + '=…' for n in names)}" if names else "")
            line += f" -> {res.get('status', '?')} {(res.get('content') or {}).get('mimeType', '') or ''}".rstrip()
            post = req.get("postData") or {}
            if post:
                pn = [p.get("name", "") for p in post.get("params") or []]
                if not pn and "json" in (post.get("mimeType") or ""):
                    try:
                        body = json.loads(post.get("text") or "")
                        pn = sorted(body) if isinstance(body, dict) else []
                    except ValueError:
                        pass
                line += f" | body {post.get('mimeType', '')} fields: {', '.join(pn) or '-'}"
            ck = [c.get("name", "") for c in req.get("cookies") or []]
            if ck:
                line += f" | cookies: {', '.join(ck)}"
            sc = []
            for h in res.get("headers") or []:
                if str(h.get("name", "")).lower() == "set-cookie":
                    parts = [x.strip() for x in str(h.get("value", "")).split(";")]
                    flags = [x for x in parts[1:] if x.split("=")[0].lower() in ("secure", "httponly", "samesite", "path", "domain")]
                    sc.append(parts[0].split("=", 1)[0] + (f" ({'; '.join(flags)})" if flags else " (no flags)"))
            if sc:
                line += f" | set-cookie: {', '.join(sc)}"
        except AttributeError:
            continue
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
        if len(out) >= HAR_LINES:
            out.append("[... more requests not included]")
            break
    out = out or ["(no requests)"]
    _har_lines_cache[key] = out
    return out


def har_summary(path, budget: list[int]) -> list[str]:
    """One line per distinct request: method, URL with parameter names only, status,
    response type, request cookie names, and Set-Cookie names with their flags.
    No header, cookie, parameter, or body values (they hold credentials). The parse is
    cached per file version; `budget` caps how many of the cached lines this prompt keeps."""
    out = []
    for line in _har_lines(path):
        if budget[0] <= 0:
            out.append("[... more requests not included]")
            break
        budget[0] -= len(line)
        out.append(line)
    return out


def _excerpt(version: evmod.Version, budget: list[int]) -> list[str]:
    out = []
    for it in version.items:
        label = it.caption or it.name or it.file
        if it.type == "image":
            out.append(f"   - screenshot: {label} (not included; attach the image if needed)")
            continue
        if it.file.lower().endswith(".har"):
            out.append(f"   - HAR file {it.name or it.file}: summary without values (cookies, tokens,"
                       " and parameter values removed):")
            out += ["     " + ln for ln in har_summary(version.path / it.file, budget)]
            continue
        if it.file.lower().endswith(".jsonl") and (it.name or it.file).split("/")[-1].lstrip("0123456789-").startswith("dom-"):
            out.append(f"   - rendered pages {it.name or it.file} (DOM snapshots of the capture): not included"
                       " (page content and tokens); the `wstg-har source` output summarizes them with values masked")
            continue
        if it.file.lower().endswith(".json"):
            state = harmod._storage_state(version.path / it.file)
            if state is not None:
                out.append(f"   - browser storage state {it.name or it.file}: summary without values:")
                out += ["     " + ln for ln in storage_summary(state)]
                continue
        if it.type == "file" and not it.file.lower().endswith(TEXT_SUFFIXES):
            out.append(f"   - file {it.name or it.file}, {it.size} bytes (binary, not included)")
            continue
        if budget[0] <= 0:
            out.append(f"   - {label}: (not included, prompt size limit reached)")
            continue
        text = (version.path / it.file).read_text(errors="replace")
        cut = min(PER_FILE, budget[0])
        more = f"\n     [... {len(text) - cut} more characters not included]" if len(text) > cut else ""
        budget[0] -= min(len(text), cut)
        body = "\n".join("     " + line for line in text[:cut].splitlines())
        out.append(f"   - {label}:\n{body}{more}")
    return out


LIST_FILES = 12        # files named per evidence in a prompt that lists instead of quoting
LIST_COMMAND = 300     # characters of the collection command kept in such a prompt


def _size(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / 1048576:.1f} MB"


def _listing(ev_id: str, version: evmod.Version) -> list[str]:
    """The files of an evidence version by name and size, for a reader that has the files
    (the evidence bundle): it opens what it needs instead of reading a quoted excerpt."""
    items = [it for it in version.items if it.type != "image"]
    images = len(version.items) - len(items)
    # A HAR is shipped as a slimmed copy, so its original size would mislead.
    names = [f"{it.file} (slimmed copy)" if it.file.lower().endswith(".har")
             else f"{it.file} ({_size(it.size or 0)})" for it in items[:LIST_FILES]]
    more = f", and {len(items) - LIST_FILES} more" if len(items) > LIST_FILES else ""
    out = [f"   - {len(items)} file(s) in evidence/{ev_id}/: {', '.join(names) or '-'}{more}"]
    if images:
        out.append(f"   - {images} screenshot(s) (not in the zip)")
    out += _extra_dirs(ev_id, version, {it.file for it in version.items})
    return out


# A collection can write many files the evidence index does not register one by one - most
# often katana-crawl's `responses/` (the saved HTTP responses) and a har-browse capture's
# `dom-*.jsonl`. The bundle ships them, so a prompt that lists files must point at them, or a
# reviewer judges from the short index files alone.
_EXTRA_SKIP = {"meta.json"}


def _extra_dirs(ev_id: str, version: evmod.Version, indexed: set[str]) -> list[str]:
    try:
        on_disk = [p for p in version.path.rglob("*") if p.is_file()]
    except OSError:
        return []
    groups: dict[str, list[Path]] = {}
    for p in on_disk:
        rel = p.relative_to(version.path).as_posix()
        if rel in indexed or rel in _EXTRA_SKIP or p.name.startswith("."):
            continue
        top = rel.split("/", 1)[0] + "/" if "/" in rel else ""
        groups.setdefault(top, []).append(p)
    out = []
    for top in sorted(k for k in groups if k):          # subdirectories, as a count
        files = groups[top]
        total = sum(p.stat().st_size for p in files)
        out.append(f"   - also evidence/{ev_id}/{top}: {len(files)} file(s), {_size(total)} "
                   "(open the ones you need)")
    loose = groups.get("", [])                           # extra top-level files, named
    if loose:
        names = ", ".join(f"{p.name} ({_size(p.stat().st_size)})" for p in sorted(loose)[:LIST_FILES])
        tail = f", and {len(loose) - LIST_FILES} more" if len(loose) > LIST_FILES else ""
        out.append(f"   - also {len(loose)} unindexed file(s) in evidence/{ev_id}/: {names}{tail}")
    return out


def findings_lines(findings: list[dict]) -> list[str]:
    out = []
    for f in findings:
        sc = f"{f['cvss']['score']} {f['cvss']['severity']} {f['cvss_vector']}" if f["cvss"] else "not rated"
        key = f" kind={f['kind']} subject={f['subject']!r}" if f.get("kind") else ""
        out.append(f"- #{f['id']} [{f['test_id']}] {f['title']} [{f['status']}] {sc}{key}")
    return out


def build(*, test: catmod.Test, scenario: catmod.Scenario, target, steps: list[dict],
          store: evmod.Store, findings: list[dict], kinds: list | None = None,
          all_tests: bool = False, excerpts: bool = True, findings_file: str | None = None,
          scanners: list[str] | None = None, scanner_steps: dict[int, int] | None = None) -> str:
    """`findings`: existing findings to show (this test's, or with all_tests the
    whole target's, for an AI agent). `kinds`: the scenario's finding kinds.
    `excerpts=False` is for a reader that has the evidence files next to the prompt (the
    evidence bundle): each evidence is listed by file name and size instead of quoted, which
    keeps the prompt small. `findings_file` names one shared file that holds the recorded
    findings, so the list is not repeated in every prompt. `scanners`: the outside scanners'
    results linked to this test (zap_report / nuclei prompt_lines), `scanner_steps`:
    {step: ZAP alerts the map puts at that step}."""
    budget = [TOTAL]
    lines = [
        "You are reviewing the result of an OWASP WSTG v4.2 test. Decide pass or fail for each step and",
        "for the whole test, using only the criteria and the evidence below. If evidence is missing or a",
        "collection failed, say so: that is never a pass. A \"Tester comment\" on a manual evidence is the",
        "tester's own record of what they observed where there is nothing to attach (for example, user names",
        "are generated by the system, so no variant can be registered). Judge from it as you would from manual",
        "evidence; a comment does not replace a failed or missing automatic collection.",
        "An evidence marked BLOCKED BY A WAF/CDN holds requests that were answered by a WAF or CDN in front",
        "of the target (a block or challenge page), not by the application. A blocked request was not",
        "tested: it does not show the application is safe. Do not answer \"pass\" for a step that rests on",
        "blocked requests; answer \"-\" and say in the reason that the WAF/CDN blocked the test (a mitigation,",
        "not a fix). If the evidence still shows the problem through the WAF/CDN, answer \"fail\" as usual.",
    ]
    tag = tagmod.selected_name(store.db, target) if getattr(target, "id", None) else ""
    if not excerpts:
        lines += ["The evidence is not quoted here: each evidence below names its files under evidence/<id>/.",
                  "Open the files you need to decide a step; a step is not judged from the file names alone."]
    lines += [
        "",
        f"Test: {test.id} {test.title}",
        f"Target: {target.name} ({target.type})",
        *([f"Condition (tag): {tag} - the evidence below was collected under this condition"] if tag else []),
        f"OWASP: {test.owasp_url}",
        "",
        f"Overview: {scenario.overview}",
        f"Pass when: {scenario.pass_criteria}",
        f"Fail when: {scenario.fail_criteria}",
    ]
    if scenario.notes:
        lines += ["Notes:"] + [f"- {n}" for n in scenario.notes]
    lines += ["", "Steps (tester verdict in brackets):"]
    seen: set[str] = set()
    for s in steps:
        lines.append(f"{s['n']}. [{s['verdict']}] {s['step'].summary}")
        if s["command"]:
            lines.append(f"   Command: {s['command']}")
        if s["operation"]:
            lines.append(f"   Operation: {s['operation']}")
        auto = s.get("auto")
        if auto is not None:
            if auto.status == "missing":
                lines.append(f"   Command output: {auto.note}")
            elif ".har" in s["step"].command and not masked_har_view(s["step"].command):
                lines.append("   Command output: not included (it reads HAR files, which hold cookies and tokens;"
                             + (" see the HAR summary below)" if excerpts else
                                " read the *.har files of the evidence listed below instead)"))
            elif budget[0] > 0:
                cut = min(PER_FILE, budget[0])
                text = auto.output or "(no output)"
                budget[0] -= min(len(text), cut)
                more = f"\n     [... {len(text) - cut} more characters not included]" if len(text) > cut else ""
                lines.append(f"   Command output (run by the tool {auto.ran_at}, exit {auto.exit_code}"
                             f"{'; ' + auto.note if auto.note else ''}):")
                lines.append("\n".join("     " + ln for ln in text[:cut].splitlines()) + more)
        if s["step"].ai_task:
            lines.append(f"   YOUR TASK for this step: {s['step'].ai_task}")
        if (scanner_steps or {}).get(s["n"]):
            lines.append(f"   ZAP alerts for this step: {scanner_steps[s['n']]} (see \"Scanner results\" below)")
        for e in s["evidence"]:
            ev = e["ev"]
            if ev.id in seen:
                lines.append(f"   Evidence {ev.id}: see above")
                continue
            seen.add(ev.id)
            version = store.load(e["owner"], ev.id) if e["owner"] else None
            c = e.get("comment")
            if not version:
                if c and c["comment"]:
                    mark = ", marked collected by the tester" if c["collected"] else ""
                    lines.append(f"   Evidence {ev.id} ({ev.title}): no file attached{mark}."
                                 f" Tester comment ({c['updated_at']}, {c['updated_by']}):")
                    lines.append("\n".join("     " + ln for ln in c["comment"].splitlines()))
                else:
                    lines.append(f"   Evidence {ev.id} ({ev.title}): NOT COLLECTED")
                continue
            lines.append(f"   Evidence {ev.id} ({ev.title}), collected {version.created_at} (v{version.version}):")
            if version.meta.get("edge"):
                lines.append(f"     BLOCKED BY A WAF/CDN: {edge.note(version.meta['edge'])}")
            if version.meta.get("argv"):
                cmd = " ".join(version.meta["argv"])
                if not excerpts and len(cmd) > LIST_COMMAND:
                    cmd = cmd[:LIST_COMMAND] + " [... full command in command.txt]"
                lines.append(f"     command: {cmd} (exit {version.meta.get('exit_code')})")
            lines += _excerpt(version, budget) if excerpts else _listing(ev.id, version)
    if scanners:
        lines += ["", "Scanner results (additional material, linked to this test by rule):",
                  "An outside scanner's alert is a lead from automated matching, not a verdict. Use it together",
                  "with the steps' evidence: it can support a fail when what it shows (the attack, the evidence,",
                  "the response) demonstrates the problem, and it can point at a request the steps did not try.",
                  "\"CONFIRMED by a person\" means the tester reproduced it; \"not checked\" ones may be false",
                  "positives (person-marked false positives are left out). No alert never means safe: do not",
                  "answer \"pass\" because the scanner found nothing. An alert on a response that looked logged",
                  "out tested the logged-out page only.", *scanners]
    where = "on this target (all tests)" if all_tests else "for this test"
    if findings and findings_file:
        lines += ["", f"Findings already recorded {where}: {len(findings)}, listed in {findings_file}"
                      " (the same list for every test; read it once)."]
    elif findings:
        lines += ["", f"Findings already recorded {where}:"] + findings_lines(findings)
    else:
        lines += ["", f"Findings already recorded {where}: none"]
    if kinds:
        lines += ["", "Finding kinds for this test (use one per finding, or \"other\"; write the subject exactly",
                  "as described, so the same problem always gets the same kind and subject):"]
        lines += [f"- {k.id}: {k.title}. Subject: {k.subject}" for k in kinds]
    lines += ["", "Answer with: a verdict per step, an overall verdict, and for each fail the observed problem,",
              "its impact, reproduction steps, and a CVSS 3.1 vector with a short rationale per metric.",
              "",
              "End the answer with this JSON block, filled in (it is imported back into the test tool).",
              "One entry per step. verdict is \"pass\", \"fail\", or \"-\" when the evidence is missing, failed,",
              "or not enough to decide. reason: one or two sentences citing the evidence.",
              "findings: one entry per distinct problem (empty list when there is none). kind and subject:",
              "from the finding kinds above. same_as: the number (#id) of a finding already recorded",
              "that describes the same problem, even with other words or from another test; such an entry",
              "is not created again. Otherwise null. steps: the step numbers that show it. cvss_vector: a full",
              "CVSS 3.1 vector (CVSS:3.1/AV:../AC:../PR:../UI:../S:../C:../I:../A:..); cvss_rationale: one",
              "line per metric. reproduction: exact commands or operations, citing the evidence.",
              "```json",
              json.dumps({"wstg_review": {
                  "test": test.id, "target": target.name, "overall": "pass | fail | -",
                  "summary": "one paragraph",
                  "steps": [{"step": s["n"], "verdict": "pass | fail | -", "reason": "..."} for s in steps],
                  "findings": [{"title": "...", "kind": (kinds[0].id if kinds else "other"),
                                "subject": "...", "same_as": None, "steps": [1], "summary": "...", "impact": "...",
                                "reproduction": "...", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                "cvss_rationale": "..."}]}},
                  indent=2),
              "```"]
    return "\n".join(lines) + "\n"
