"""Tools tab: helpers the tester uses by hand while testing.

URLs: /t/<target>/tools (list), /t/<target>/tools/replay (request replay),
/t/<target>/tools/capture (browser capture: start `wstg capture` from the web; see
capture_run.py).

Request replay reads a request copied from Burp (raw text or a 'Save items' XML
export), applies the changes asked for, and shows an equivalent curl command,
a `wstg-replay` command line, and a standalone Python script. An admin may also
send it once from here: the host and port must be in the target's scope record,
and a method that may change the target (anything but GET, HEAD, OPTIONS,
TRACE) needs the owner's agreement ticked. Each send is written to the audit
log (method, URL, status; not the headers or body).

Opened from a manual evidence page (`?ev=<evidence id>`), the page keeps that
evidence. After *Send once* the result is shown first; *Add to <evidence>* then
adds the request as sent and the response (or the error) to it as a new text
item, without sending again. Until then the result waits in
`<evidence root>/<target>/_replay/<random>.json` (owner-only; removed when added,
or after a day).
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import shlex
import time
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

from . import capture as capmod
from . import capture_run as crun
from . import cryp_run as drun
from . import forge as fmod
from . import forge_run as frun
from . import inject as imod
from . import inject_run as irun
from . import har as harmod
from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import provenance
from . import replay as rp
from . import runner as rmod
from . import targets as tmod
from . import xss_run as xrun
from . import zap_report
from . import xxe_run as xxerun
from . import rawreq_run as rawrun
from . import hostinj_run as hostrun
from . import ssrf_run as ssrfrun
from . import errh_run as errhrun
from . import openredir_run as redirrun
from . import domxss_run as domrun
from . import busl_run as buslrun
from . import busl3_run as busl3run
from . import timing_run as timingrun
from . import limit_run as limitrun
from . import misuse_run as misuserun
from . import htmli_run as htmlirun
from . import cssi_run as cssirun
from . import cres_run as cresrun
from . import pmsg_run as pmsgrun
from . import xssi_run as xssirun
from . import cors_run as corsrun
from . import cloud_run as cloudrun
from . import ws_run as wsrun
from . import clickjack_run as cjrun
from . import users
from .config import Config
from .web import admin_required, login_required

MAX_RAW = 2 * 1024 * 1024
SHOW_BODY = 64 * 1024
PENDING = "_replay"
PENDING_TTL = 86400
_TOKEN_RE = re.compile(r"[0-9a-f]{32}")

TOOLS = [
    {"endpoint": "tool_capture", "title": "Browser capture",
     "summary": "Record a browsing session (HAR, storage state, and the pages after JavaScript) into har-browse, "
                "har-logout, or har-timeout: start it here, walk the target in the Chromium window that opens on "
                "the tool's host desktop, then press Stop and save here. Replaces running `wstg capture` "
                "in a terminal."},
    {"endpoint": "tool_replay", "title": "Request replay",
     "summary": "Paste a request from Burp (Proxy history or Repeater: Copy to file, or select all and copy), "
                "change headers, cookies, or parameters, and get a curl command, a wstg-replay command line, "
                "or a Python script for repeated requests. An admin can send it once from here "
                "(scope-checked). Opened from a manual evidence page, it adds the request and response "
                "to that evidence."},
    {"endpoint": "tool_decrypt", "title": "Padding oracle decrypt",
     "summary": "Confirm a suspected CBC padding oracle (WSTG-CRYP-02 step 4): decrypt one block of a "
                "value the step-3 probe flagged, without the key. The in-house padbuster equivalent "
                "(Python HTTP client, only the target host, keeps the session). Run the step-3 probe "
                "first, pick a SUSPECTED-ORACLE candidate, and run it by agreement - thousands of requests."},
    {"endpoint": "tool_forge", "title": "Parameter forging",
     "summary": "Forge a request with undisclosed parameters (WSTG-BUSL-02 step 2): take a real request from the "
                "capture, add or override parameters the UI never offers (price, role, status, userId, discount), "
                "and compare the response with the baseline. Reuses the request's captured session; changes the "
                "target, so run it by agreement. The judge (step 3) decides whether the server trusted the value."},
    {"endpoint": "tool_xss", "title": "Reflected XSS confirm",
     "summary": "Confirm a REFLECTED-UNENCODED parameter in a headless browser (WSTG-INPV-01 step 4): take the "
                "parameters reflection-check flagged, send a standard sentinel payload (a tiny inline script, no "
                "attack, no data access), and check whether it actually runs - the page's CSP is part of the test. "
                "Reuses the captured session. It sends a real payload, so a WAF may flag it; run it by agreement."},
    {"endpoint": "tool_inject", "title": "Injection probe",
     "summary": "Probe the WSTG-INPV injection points (SQLi, SSTI, ...): for each parameter from the crawl and "
                "the capture, send a small standard payload set (no bypass fuzzing, no scanner) and classify the "
                "response by error signature, boolean divergence, evaluated result, or response delay. Gathers the "
                "evidence; the per-WSTG judge decides. Reuses the captured session; sends active payloads, so run "
                "it by agreement."},
    {"endpoint": "tool_xxe", "title": "XML injection / XXE",
     "summary": "Probe the XML requests from the capture (WSTG-INPV-07 step 2): for each, inject structure-breaking "
                "characters (looking for an XML parser error) and a DOCTYPE with an external entity to a unique "
                "NON-existent local path (looking for that path echoed back, i.e. external-entity resolution). No "
                "real file is read. Out-of-band XXE and docx/svg/SAML uploads stay manual. Reuses the captured "
                "session; sends active payloads, so run it by agreement."},
    {"endpoint": "tool_raw", "title": "Raw request probe",
     "summary": "Send path-normalisation variants of a blocked path and a small malformed-request battery "
                "(WSTG-INPV-16 step 2): flags a front-end bypass when a variant is not blocked, and parser "
                "preconditions (duplicate Host/Content-Length, bare-LF). The oversized-header step is opt-in "
                "(it can destabilise the parser). The judge decides against the owner's front-end config; sends "
                "raw/malformed requests, so run it by agreement."},
    {"endpoint": "tool_host", "title": "Host header probe",
     "summary": "Send a forged Host and the common proxy host headers (X-Forwarded-Host, Forwarded, "
                "duplicate Host, absolute-URI) across several paths (WSTG-INPV-17 step 2) and flag where the "
                "forged marker is reflected into a redirect, a header, or an absolute URL in the body. The "
                "cache-poisoning check (on a unique cache-buster URL only) is opt-in. The password-reset email "
                "link stays a manual out-of-band check; sends forged-Host requests, so run it by agreement."},
    {"endpoint": "tool_ssrf", "title": "SSRF probe",
     "summary": "Put internal, metadata (169.254.169.254), loopback, notation-bypass and file:// values into each "
                "URL/host input (WSTG-INPV-19 step 2) and flag SUSPECTED-ssrf when fetched content (a /etc/passwd line, "
                "a cloud-metadata signature) comes back. The out-of-band callback host and the gopher/dict scheme "
                "probes are opt-in; the blind case stays a manual interaction-log check. Points the server at internal "
                "targets, so run it by agreement."},
    {"endpoint": "tool_errh", "title": "Error-handling probe",
     "summary": "Drive errors across the endpoints from the crawl and HAR (WSTG-ERRH-01 step 2) with a quote, an "
                "oversized value, a non-numeric value, broken JSON, and a non-existent path, and flag SUSPECTED-leak "
                "when a response discloses a stack trace, a SQL error, an internal path, a framework debug page, or a "
                "language error banner. It repeats each request's own method only; sends broken input, so run it by "
                "agreement."},
    {"endpoint": "tool_redir", "title": "Open-redirect probe",
     "summary": "Put an external marker host into each redirect-controlling input (next, url, return, ...) with the "
                "usual bypass shapes (WSTG-CLNT-04 step 2) and flag SUSPECTED-open-redirect when it comes back in a "
                "Location header, a meta refresh, or a JS navigation sink. It does not follow redirects and the marker "
                "does not resolve, so nothing navigates off-site; a bare reflection is left to confirm in a browser. "
                "Sends crafted values, so run it by agreement."},
    {"endpoint": "tool_domxss", "title": "DOM-XSS probe",
     "summary": "Drive a marker payload from a client-side source (the URL fragment and each query parameter) into a "
                "sink in a real headless browser (WSTG-CLNT-01/02 step 2) and flag SUSPECTED-dom-xss when it executes "
                "(a window flag set by an onerror/onload handler or a hooked alert). Loads pages read-only with the "
                "captured session; drives a real XSS payload, so run it by agreement."},
    {"endpoint": "tool_busl", "title": "Validation probe",
     "summary": "Read the client constraints on each crawled form (number min/max, maxlength, required, typed inputs) "
                "and submit the form once valid, then once per field with a value that breaks its constraint "
                "(WSTG-BUSL-01 step 2), flagging SUSPECTED-accepted when the server answers the violation like the valid "
                "baseline (client-only validation). Submitting forms can change state, so it is mutating and runs only "
                "by agreement."},
    {"endpoint": "tool_busl3", "title": "Integrity probe",
     "summary": "Tamper with the signed tokens a request carries (WSTG-BUSL-03 step 2): for each JWT or opaque "
                "signed value in an Authorization header, a cookie, or a parameter, resend the request with the "
                "signature stripped, flipped, set to alg=none, or the payload changed under the original signature, "
                "and flag SUSPECTED-accepted when the server answers it like the untampered baseline (signature not "
                "enforced). Plain values and totals are the Parameter forging tool's job; this one only touches "
                "signatures. Reuses the captured session; resends authenticated requests, so run it by agreement, "
                "then collect the server-side logs (integrity-server-logs)."},
    {"endpoint": "tool_timing", "title": "Race probe",
     "summary": "Fire several identical copies of one captured state-changing request concurrently (WSTG-BUSL-04 "
                "step 2, the timing-window / race half) and flag SUSPECTED-double-apply when more than one succeeds "
                "- a one-time guard (coupon, withdrawal, last seat) that is not atomic. Groups answers by "
                "status/size/body-hash (bodies are never printed). Reuses the captured session; actually performs "
                "the action several times at once, so run it by agreement on data that can be rolled back. The "
                "response-timing side-channel (step 1) stays the wstg-timing diff command on the WSTG page."},
    {"endpoint": "tool_limit", "title": "Usage-limit probe",
     "summary": "Repeat one captured state-changing request many times in a row (WSTG-BUSL-05 step 2) and flag "
                "SUSPECTED-no-limit when the response never changes (nothing stopped the repetition) or report the "
                "use where it changed (the likely limit). With the session-reset option it resends with the cookie "
                "removed and flags a per-session counter a fresh session resets. Groups answers by status/size/"
                "body-hash (bodies are never printed). Reuses the captured session; performs the action each time, "
                "so run it by agreement on roll-back-able test data. The concurrency bypass is the Race probe "
                "(WSTG-BUSL-04)."},
    {"endpoint": "tool_misuse", "title": "Misuse probe",
     "summary": "Send a rapid burst of one captured request (WSTG-BUSL-07 step 1, the active-defence half) and flag "
                "the request where a client-observable defence appears - a 429/503, a Retry-After header, a 403 "
                "block, a captcha / 'unusual traffic' challenge page, a dropped connection - or SUSPECTED-no-active-"
                "defence when none does; an optional browser-vs-scanner User-Agent check. Passive logging/alerting "
                "is not visible here (keep monitoring-answer). A burst is a load test and may hit a state-changing "
                "endpoint, so run it by agreement within what the target can bear."},
    {"endpoint": "tool_htmli", "title": "HTML injection probe",
     "summary": "Inject real markup (a heading, an attribute break-out, a content-spoofing fake link) into each GET "
                "parameter and POST form field (WSTG-CLNT-03 step 2) and report per input interpreted (the marker "
                "comes back in a real tag), escaped, filtered, or not-reflected. With render confirm it loads each "
                "interpreted GET case in a headless browser and checks the DOM for the injected element (step 3). "
                "The character-level encoding view is reflection-check (WSTG-INPV-01). Submitting a form may change "
                "state, so run it by agreement."},
    {"endpoint": "tool_cssi", "title": "CSS injection probe",
     "summary": "Inject CSS into each GET parameter and POST form field (WSTG-CLNT-05 step 2) and report per input "
                "injected (the CSS comes back un-encoded inside a style attribute or <style> block), escaped, "
                "not-in-style (HTML injection, see WSTG-CLNT-03), or not-reflected. Real value exfiltration is "
                "out-of-band and stays a manual PoC. Submitting a form may change state, so run it by agreement."},
    {"endpoint": "tool_cres", "title": "Resource-manipulation probe",
     "summary": "Drive an attacker resource marker from the URL fragment and each query parameter in a headless "
                "browser and watch the network (WSTG-CLNT-06 step 2): SUSPECTED-resource-manipulation when the page "
                "requests the marker host, i.e. a script/iframe/image src, fetch/XHR target, or JSONP callback was "
                "built from the input. The marker host is non-resolving; it reuses the captured session and otherwise "
                "contacts only the base host. An active probe, so run it by agreement."},
    {"endpoint": "tool_cors", "title": "CORS probe",
     "summary": "Send safe GET requests with crafted Origins (arbitrary, null, host-substring) to every crawled "
                "endpoint and read the CORS headers (WSTG-CLNT-07 step 2): reflects-origin+creds / null+creds when an "
                "untrusted origin can read authenticated data, else reflects-origin / wildcard / ok. Reuses the "
                "captured session, contacts only the base host, and changes nothing (no agreement needed)."},
    {"endpoint": "tool_cloud", "title": "Cloud storage probe",
     "summary": "Give the storage URLs (S3, Azure Blob, Google Cloud Storage, Spaces, R2, Oracle, OSS) and check each "
                "bucket or container for anonymous listing, a readable ACL / policy / IAM that grants to everyone, a "
                "dangling (non-existent) bucket name, and anonymous reading of the given objects (WSTG-CONF-11 step "
                "4); signed URLs are read offline for lifetime and permissions. Only hosts the owner confirmed in "
                "cloud-storage-ownership (or in the scope record) are contacted. GET only, nothing changes."},
    {"endpoint": "tool_ws", "title": "WebSocket probe",
     "summary": "Drive the handshake of each ws(s):// endpoint on the base host found in the scripts (WSTG-CLNT-10 "
                "step 2): insecure-transport (plain ws://), no-origin-check (101 to a forged Origin = cross-site "
                "WebSocket hijacking), handshake-no-auth. It opens the handshake and closes without sending a "
                "message, reuses the captured session, and changes nothing. Per-message authorization stays manual."},
    {"endpoint": "tool_clickjack", "title": "Clickjacking probe",
     "summary": "Confirm the framing-header verdict in a real browser (WSTG-CLNT-09 step 3): for each crawled page it "
                "loads a cross-origin PoC that frames the target and reports FRAMED (the page rendered inside the "
                "frame = clickjackable, and a browser also catches frame-ancestors and JS frame-busting) or "
                "framing-denied, saving the PoC. Loads pages read-only and changes nothing. Whether a FRAMED page is "
                "state-changing stays the manual judge."},
    {"endpoint": "tool_pmsg", "title": "postMessage confirm",
     "summary": "Confirm a flagged postMessage receiver in a real browser (WSTG-CLNT-11 step 2): for each crawled page "
                "it frames the target on a foreign (opaque null) origin and posts a unique marker message in a few "
                "common shapes; ACCEPTED when the marker reaches a DOM/eval sink (a receiver acted on an "
                "attacker-origin message without checking event.origin). The marker is harmless and it reuses the "
                "captured session; sending a foreign-origin message is an active probe, so run it by agreement. The "
                "static view is the web-messaging-tests evidence (wstg-pmsg over the capture)."},
    {"endpoint": "tool_xssi", "title": "XSSI confirm",
     "summary": "Confirm a cross-site script inclusion in a real browser (WSTG-CLNT-13 step 3): for each JS/JSON "
                "endpoint the capture recorded it loads an attacker page on a foreign origin that pulls the endpoint "
                "in with <script src>, reusing the captured session, and reports ACCEPTED when the data is read "
                "cross-origin (a JSONP callback fires or a global holding data is defined). The browser attaches the "
                "auth cookie only when it is SameSite=None, so it confirms the SameSite effect end to end. Pulls an "
                "authenticated endpoint cross-site, so run it by agreement. The static view is the xssi-tests "
                "evidence (wstg-har xssi over the capture)."},
]


def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip()]


def register(app: Flask, cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store) -> None:
    # Inputs a probe or its added result read that have a newer version now (provenance.py).
    app.jinja_env.globals["outdated_inputs"] = lambda inputs: provenance.outdated(store, inputs)

    def target_evidence(t: tmod.Target, eid: str) -> catmod.Evidence | None:
        """The manual evidence of this target a replay may be added to (404 when not)."""
        if not eid:
            return None
        ev = cat.evidence.get(eid)
        if not ev or ev.kind != "manual" or tmod.evidence_owner(t, ev.target_type) != t.name:
            abort(404)
        return ev

    def load_target(name: str) -> tmod.Target:
        t = tmod.get(db, name)
        if not t:
            abort(404)
        g.target = t
        session["target"] = t.name
        return t

    @app.get("/t/<name>/tools")
    @login_required
    def tools_tab(name: str):
        load_target(name)
        return render_template("tools_tab.html", tab="tools", tools=TOOLS)

    @app.get("/t/<name>/tools/capture")
    @login_required
    def tool_capture(name: str):
        t = load_target(name)
        st = crun.status(cfg, t)
        problem, base_url = "", ""
        if t.type != "fqdn":
            problem = "a browser capture needs an FQDN target"
        else:
            try:
                scope = tmod.get_scope(db, t)
                base_url = scope.base_url or f"https://{t.name}"
                probs = tmod.scope_problems(scope)
                if probs:
                    problem = "the scope record does not allow it yet: " + "; ".join(probs)
            except tmod.TargetError as e:
                problem = str(e)
        role = request.args.get("role", "user")
        # Collected evidence that read an older capture: offer to collect it again.
        captures = tuple(dict.fromkeys(eid for _, eid, _ in crun.ROLES))
        redo, redo_notes = ([], []) if st and st.get("running") else \
            rmod.stale_plan(cat, store, cfg, t, "full", from_ids=captures)
        old_results = [] if st and st.get("running") else \
            [o for o in provenance.outdated_results(store, cat, t) if {i["id"] for i in o["outdated"]} & set(captures)]
        return render_template("tool_capture.html", tab="tools", st=st, problem=problem, base_url=base_url,
                               redo=redo, redo_notes=redo_notes, captures=captures, old_results=old_results,
                               job_active=rmod.active_job(db, t) is not None,
                               roles=crun.ROLES, role=role, display=crun.display_env(cfg)["DISPLAY"],
                               warmed={r: capmod.profile_warmed(capmod.profile_for(cfg, t, r)) for r, _, _ in crun.ROLES},
                               kill_after=crun.KILL_AFTER, stall_after=crun.STALL_AFTER)

    @app.post("/t/<name>/tools/capture/start")
    @admin_required
    def tool_capture_start(name: str):
        t = load_target(name)
        role = request.form.get("role", "").strip()
        url = request.form.get("url", "").strip()
        cdp = request.form.get("cdp", "").strip()
        builtin = request.form.get("builtin") == "1"
        rewarm = request.form.get("rewarm") == "1" and not builtin and not cdp
        try:
            if role and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}", role):
                raise crun.CaptureRunError("a role is letters, digits, '-' and '_' (for example user, admin, logout)")
            if cdp and not re.fullmatch(r"https?://[A-Za-z0-9._\-]+(:\d+)?/?", cdp):
                raise crun.CaptureRunError("attach URL must be like http://127.0.0.1:9222")
            if t.type != "fqdn":
                raise crun.CaptureRunError("a browser capture needs an FQDN target")
            scope = tmod.get_scope(db, t)
            probs = tmod.scope_problems(scope)
            if probs:
                raise crun.CaptureRunError("the scope record does not allow it: " + "; ".join(probs))
            capmod._start_url(t, scope, url or None)
            crun.start(cfg, t, role=role, url=url, cdp=cdp, builtin=builtin, rewarm=rewarm,
                       actor=g.user["username"])
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.capture.start", target=t.name, role=role,
                         url=url or None, cdp=cdp or None, builtin=builtin or None, rewarm=rewarm or None)
            if cdp:
                flash("Capture started (attach): recording your Chrome at " + cdp
                      + ". Walk the target there, then press Stop and save.")
            elif builtin:
                flash("Capture started: the built-in browser opens on the tool's host. "
                      "Walk the target, then press Stop and save.")
            elif rewarm:
                flash("Capture started with a warm-up first: a Chrome window opens with NO recording. Sign in to "
                      "Google and log in to the target there, then CLOSE that window; recording starts in a new "
                      "window with that session. Walk the target, then press Stop and save.")
            else:
                flash("Capture started: a real Chrome opens on the tool's host (past reCAPTCHA). "
                      "Log in and walk the target, then press Stop and save.")
        except (crun.CaptureRunError, capmod.CaptureError, tmod.TargetError, tmod.ScopeError, OSError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_capture", name=t.name))

    @app.post("/t/<name>/tools/capture/stop")
    @admin_required
    def tool_capture_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                crun.kill(cfg, t)
            elif request.form.get("how") == "proceed":
                crun.request_proceed(cfg, t)
                flash("Warm-up done: the warm-up Chrome is closing; recording starts in a new window.")
            else:
                crun.request_stop(cfg, t, request.form.get("how", "save"))
        except (crun.CaptureRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_capture", name=t.name))

    def decrypt_context(t: tmod.Target) -> dict:
        """Scope check, base URL, candidate list, and the current/last decrypt."""
        problem, base_url = "", ""
        if t.type != "fqdn":
            problem = "a padding-oracle decrypt needs an FQDN target"
        else:
            try:
                scope = tmod.get_scope(db, t)
                base_url = scope.base_url or f"https://{t.name}"
                probs = tmod.scope_problems(scope)
                if probs:
                    problem = "the scope record does not allow it yet: " + "; ".join(probs)
                else:
                    tmod.check_command(t, scope, [base_url + "/"], passive=False)
            except (tmod.TargetError, tmod.ScopeError) as e:
                problem = str(e)
        cands, list_error = [], ""
        if not problem:
            try:
                cands = drun.candidates(cfg, t, base_url)
            except drun.DecryptRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "st": drun.status(cfg, t), "pause": cfg.pause,
                "confirm_ev": cat.evidence.get("padding-oracle-confirm"), "kill_after": drun.KILL_AFTER}

    @app.get("/t/<name>/tools/decrypt")
    @login_required
    def tool_decrypt(name: str):
        t = load_target(name)
        return render_template("tool_decrypt.html", **decrypt_context(t))

    @app.post("/t/<name>/tools/decrypt/start")
    @admin_required
    def tool_decrypt_start(name: str):
        t = load_target(name)
        ctx = decrypt_context(t)
        try:
            if ctx["problem"]:
                raise drun.DecryptRunError(ctx["problem"])
            if request.form.get("agree") != "1":
                raise drun.DecryptRunError("tick the box to confirm the owner agreed to this request volume")
            n = int(request.form.get("candidate") or 0)
            label = next((c["label"] for c in ctx["cands"] if c["n"] == n), "")
            if not label:
                raise drun.DecryptRunError("pick a candidate from the list")
            drun.start(cfg, t, base_url=ctx["base_url"], candidate=n, label=label,
                       actor=g.user["username"], discard=request.form.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.decrypt.start", target=t.name, candidate=n)
            flash(f"Decrypt started for candidate {n}. It may take a long time; the page refreshes while it runs.")
        except (drun.DecryptRunError, ValueError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_decrypt", name=t.name))

    @app.post("/t/<name>/tools/decrypt/stop")
    @admin_required
    def tool_decrypt_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                drun.kill(cfg, t)
            else:
                drun.request_stop(cfg, t)
        except (drun.DecryptRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_decrypt", name=t.name))

    @app.post("/t/<name>/tools/decrypt/add")
    @login_required
    def tool_decrypt_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        ev = target_evidence(t, "padding-oracle-confirm")
        st = drun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished decrypt result to add.")
            return redirect(url_for("tool_decrypt", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Padding-oracle decrypt: candidate {st.get('candidate')}"
            v = store.add_text(t, ev.id, drun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            drun.mark_added(cfg, t)
            flash(f"Added to {ev.id} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=ev.id))

    def _ev_latest(t: tmod.Target, eid: str):
        link = tmod.evidence_dir(cfg, t) / eid / "latest"
        return str(link.resolve()) if link.is_dir() else None

    def forge_base(t: tmod.Target) -> tuple[str, str]:
        """(base URL, problem). Scope-checked, FQDN only."""
        if t.type != "fqdn":
            return "", "parameter forging needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    DEFAULT_FORGE_PARAMS = "price=1\ndiscount=100\nrole=admin\nisAdmin=true\nstatus=approved\nuserId=1\nquantity=1"

    def forge_context(t: tmod.Target) -> dict:
        base_url, problem = forge_base(t)
        har = _ev_latest(t, "har-browse")
        reqs = fmod.gather_requests(base_url, Path(har) if har else None) if base_url else []
        hints = fmod.candidate_params(Path(_ev_latest(t, "katana-crawl")) if _ev_latest(t, "katana-crawl") else None)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "reqs": reqs, "hints": hints,
                "has_har": bool(har), "st": frun.status(cfg, t), "pause": cfg.pause,
                "confirm_ev": cat.evidence.get("forge-request-tests"), "kill_after": frun.KILL_AFTER,
                "params_text": request.form.get("params") or DEFAULT_FORGE_PARAMS}

    @app.get("/t/<name>/tools/forge")
    @login_required
    def tool_forge(name: str):
        t = load_target(name)
        return render_template("tool_forge.html", **forge_context(t))

    @app.post("/t/<name>/tools/forge/start")
    @admin_required
    def tool_forge_start(name: str):
        t = load_target(name)
        ctx = forge_context(t)
        f = request.form
        try:
            if ctx["problem"]:
                raise frun.ForgeRunError(ctx["problem"])
            params = fmod._parse_params(_lines(ctx["params_text"]))
            if not params:
                raise frun.ForgeRunError("give at least one parameter as name=value")
            if f.get("agree") != "1":
                raise frun.ForgeRunError("tick the box to confirm the owner agreed to this (it changes the target)")
            # Chosen requests (none ticked = all); scope-check each one's host/port.
            chosen = sorted({int(x) for x in f.getlist("request") if x.isdigit() and 1 <= int(x) <= len(ctx["reqs"])})
            targets = [ctx["reqs"][n - 1] for n in chosen] or ctx["reqs"]
            if not targets:
                raise frun.ForgeRunError("no request to forge")
            scope = tmod.get_scope(db, t)
            for r in targets:
                sp = urlsplit(r.url)
                port = sp.port or (443 if sp.scheme == "https" else 80)
                tmod.check_command(t, scope, [f"https://{sp.hostname}:{port}/"], passive=False)
            frun.start(cfg, t, base_url=ctx["base_url"], requests=chosen, params=[f"{n}={v}" for n, v in params],
                       actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.forge.start", target=t.name,
                         count=len(chosen) or len(ctx["reqs"]))
            flash(f"Forge batch started for {len(chosen) or len(ctx['reqs'])} request(s); the page refreshes while it runs.")
        except (frun.ForgeRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_forge", name=t.name))

    @app.post("/t/<name>/tools/forge/stop")
    @admin_required
    def tool_forge_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                frun.kill(cfg, t)
            else:
                frun.request_stop(cfg, t)
        except (frun.ForgeRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_forge", name=t.name))

    @app.post("/t/<name>/tools/forge/add")
    @login_required
    def tool_forge_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = frun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished forge batch to add.")
            return redirect(url_for("tool_forge", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Forge batch: {st.get('label', '')}"
            v = store.add_text(t, "forge-request-tests", frun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            frun.mark_added(cfg, t)
            flash(f"Added to forge-request-tests (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid="forge-request-tests"))

    # ---- Reflected XSS confirm (WSTG-INPV-01 step 4) ------------------------------
    def xss_base(t: tmod.Target) -> tuple[str, str]:
        """(base URL, problem). Scope-checked, FQDN only."""
        if t.type != "fqdn":
            return "", "reflected XSS confirmation needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def xss_context(t: tmod.Target) -> dict:
        base_url, problem = xss_base(t)
        cands, list_error = [], ""
        if base_url and _ev_latest(t, "reflection-check"):
            try:
                cands = xrun.candidates(cfg, t, base_url)
            except xrun.XssRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_reflect": bool(_ev_latest(t, "reflection-check")),
                "st": xrun.status(cfg, t), "pause": cfg.pause, "kill_after": xrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get("xss-reflected-tests")}

    @app.get("/t/<name>/tools/xss")
    @login_required
    def tool_xss(name: str):
        t = load_target(name)
        return render_template("tool_xss.html", **xss_context(t))

    @app.post("/t/<name>/tools/xss/start")
    @admin_required
    def tool_xss_start(name: str):
        t = load_target(name)
        ctx = xss_context(t)
        f = request.form
        try:
            if ctx["problem"]:
                raise xrun.XssRunError(ctx["problem"])
            if not ctx["cands"]:
                raise xrun.XssRunError("no REFLECTED-UNENCODED parameter; collect reflection-check first")
            if f.get("agree") != "1":
                raise xrun.XssRunError("tick the box to confirm the owner agreed (it sends a real XSS payload)")
            ncand = len(ctx["cands"])
            chosen = sorted({int(x) for x in f.getlist("candidate") if x.isdigit() and 1 <= int(x) <= ncand})
            # Scope-check each chosen candidate's host/port (the url reflection-check sent).
            scope = tmod.get_scope(db, t)
            for it in (ctx["cands"] if not chosen else [ctx["cands"][n - 1] for n in chosen]):
                sp = urlsplit(it["url"])
                port = sp.port or (443 if sp.scheme == "https" else 80)
                tmod.check_command(t, scope, [f"https://{sp.hostname}:{port}/"], passive=False)
            xrun.start(cfg, t, base_url=ctx["base_url"], candidates=chosen, actor=g.user["username"],
                       discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.xss.start", target=t.name, count=len(chosen) or ncand)
            flash(f"XSS confirm started for {len(chosen) or ncand} parameter(s); the page refreshes while it runs.")
        except (xrun.XssRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_xss", name=t.name))

    @app.post("/t/<name>/tools/xss/stop")
    @admin_required
    def tool_xss_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                xrun.kill(cfg, t)
            else:
                xrun.request_stop(cfg, t)
        except (xrun.XssRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_xss", name=t.name))

    @app.post("/t/<name>/tools/xss/add")
    @login_required
    def tool_xss_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = xrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished XSS confirm to add.")
            return redirect(url_for("tool_xss", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Reflected XSS confirm: {st.get('label', '')}"
            v = store.add_text(t, "xss-reflected-tests", xrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            shots = xrun.screenshots(cfg, t)
            if shots:
                store.add_images(t, "xss-reflected-tests", shots, g.user["username"], inputs=st.get("inputs"))
            xrun.mark_added(cfg, t)
            flash(f"Added to xss-reflected-tests (version {v.version})"
                  + (f" plus {len(shots)} screenshot(s)." if shots else "."))
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid="xss-reflected-tests"))

    # ---- Injection probe (WSTG-INPV active-probe steps) --------------------------
    def inject_base(t: tmod.Target) -> tuple[str, str]:
        """(base URL, problem). Scope-checked, FQDN only."""
        if t.type != "fqdn":
            return "", "injection probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def inject_pack(req) -> str:
        p = (req.get("pack") or "sqli").strip()
        return p if p in imod.PACKS else "sqli"

    def inject_context(t: tmod.Target, pack: str) -> dict:
        base_url, problem = inject_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = irun.candidates(cfg, t, base_url, pack)
            except irun.InjectRunError as e:
                list_error = str(e)
        p = imod.PACKS[pack]
        return {"tab": "tools", "problem": problem, "base_url": base_url, "pack": pack,
                "packs": imod.PACKS, "pack_title": p.title, "pack_wstg": p.wstg, "checks": p.checks,
                "pack_warn": p.warn,
                "cands": cands, "list_error": list_error, "has_src": has_src,
                "st": irun.status(cfg, t, pack), "pause": cfg.pause, "kill_after": irun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(irun.PACK_EVIDENCE.get(pack))}

    @app.get("/t/<name>/tools/inject")
    @login_required
    def tool_inject(name: str):
        t = load_target(name)
        return render_template("tool_inject.html", **inject_context(t, inject_pack(request.args)))

    @app.post("/t/<name>/tools/inject/start")
    @admin_required
    def tool_inject_start(name: str):
        t = load_target(name)
        pack = inject_pack(request.form)
        ctx = inject_context(t, pack)
        f = request.form
        try:
            if ctx["problem"]:
                raise irun.InjectRunError(ctx["problem"])
            if not ctx["cands"]:
                raise irun.InjectRunError("no candidate parameter; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise irun.InjectRunError("tick the box to confirm the owner agreed (it sends active payloads)")
            ncand = len(ctx["cands"])
            chosen = sorted({int(x) for x in f.getlist("request") if x.isdigit() and 1 <= int(x) <= ncand})
            irun.start(cfg, t, base_url=ctx["base_url"], pack=pack, requests=chosen,
                       actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.inject.start", target=t.name,
                         count=len(chosen) or ncand)
            flash(f"{ctx['pack_title']} started for {len(chosen) or ncand} parameter(s); the page refreshes while it runs.")
        except (irun.InjectRunError, ValueError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_inject", name=t.name, pack=pack))

    @app.post("/t/<name>/tools/inject/stop")
    @admin_required
    def tool_inject_stop(name: str):
        t = load_target(name)
        pack = inject_pack(request.form)
        try:
            if request.form.get("how") == "kill":
                irun.kill(cfg, t, pack)
            else:
                irun.request_stop(cfg, t, pack)
        except (irun.InjectRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_inject", name=t.name, pack=pack))

    @app.post("/t/<name>/tools/inject/add")
    @login_required
    def tool_inject_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        pack = inject_pack(request.form)
        eid = irun.PACK_EVIDENCE.get(pack)
        st = irun.status(cfg, t, pack)
        if not eid or not st or st.get("running") or not st.get("finished"):
            flash("No finished probe to add.")
            return redirect(url_for("tool_inject", name=t.name, pack=pack))
        try:
            caption = request.form.get("caption", "").strip() or f"{pack} injection probe: {st.get('label', '')}"
            v = store.add_text(t, eid, irun.result_text(cfg, t, pack), caption, g.user["username"], inputs=st.get("inputs"))
            irun.mark_added(cfg, t, pack)
            flash(f"Added to {eid} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=eid))

    def xxe_base(t: tmod.Target):
        """(base URL, problem). Scope-checked, FQDN only."""
        if t.type != "fqdn":
            return "", "XML injection / XXE probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def xxe_context(t: tmod.Target) -> dict:
        base_url, problem = xxe_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = xxerun.candidates(cfg, t, base_url)
            except xxerun.XxeRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": xxerun.status(cfg, t), "pause": cfg.pause, "kill_after": xxerun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(xxerun.EVIDENCE)}

    @app.get("/t/<name>/tools/xxe")
    @login_required
    def tool_xxe(name: str):
        t = load_target(name)
        return render_template("tool_xxe.html", **xxe_context(t))

    @app.post("/t/<name>/tools/xxe/start")
    @admin_required
    def tool_xxe_start(name: str):
        t = load_target(name)
        ctx = xxe_context(t)
        f = request.form
        try:
            if ctx["problem"]:
                raise xxerun.XxeRunError(ctx["problem"])
            if not ctx["cands"]:
                raise xxerun.XxeRunError("no XML entry point; collect katana-crawl or capture har-browse first")
            if f.get("agree") != "1":
                raise xxerun.XxeRunError("tick the box to confirm the owner agreed (it sends active payloads)")
            ncand = len(ctx["cands"])
            chosen = sorted({int(x) for x in f.getlist("request") if x.isdigit() and 1 <= int(x) <= ncand})
            xxerun.start(cfg, t, base_url=ctx["base_url"], requests=chosen,
                         actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.xxe.start", target=t.name, count=len(chosen) or ncand)
            flash(f"XXE probe started for {len(chosen) or ncand} XML request(s); the page refreshes while it runs.")
        except (xxerun.XxeRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_xxe", name=t.name))

    @app.post("/t/<name>/tools/xxe/stop")
    @admin_required
    def tool_xxe_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                xxerun.kill(cfg, t)
            else:
                xxerun.request_stop(cfg, t)
        except (xxerun.XxeRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_xxe", name=t.name))

    @app.post("/t/<name>/tools/xxe/add")
    @login_required
    def tool_xxe_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = xxerun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished XXE probe to add.")
            return redirect(url_for("tool_xxe", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"XML injection / XXE probe: {st.get('label', '')}"
            v = store.add_text(t, xxerun.EVIDENCE, xxerun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            xxerun.mark_added(cfg, t)
            flash(f"Added to {xxerun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=xxerun.EVIDENCE))

    def raw_base(t: tmod.Target):
        """(base URL, problem). Scope-checked, FQDN only."""
        if t.type != "fqdn":
            return "", "raw request probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def _raw_paths(form) -> list[str]:
        out = []
        for line in (form.get("paths") or "").splitlines():
            line = line.strip()
            if line:
                out.append(line if line.startswith("/") else "/" + line)
        return out[:40]

    def raw_context(t: tmod.Target, paths=None) -> dict:
        base_url, problem = raw_base(t)
        cands, list_error = [], ""
        if base_url:
            try:
                cands = rawrun.candidates(cfg, t, base_url, paths or [])
            except rawrun.RawRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_katana": bool(_ev_latest(t, "katana-crawl")),
                "st": rawrun.status(cfg, t), "pause": cfg.pause, "kill_after": rawrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(rawrun.EVIDENCE)}

    @app.get("/t/<name>/tools/raw")
    @login_required
    def tool_raw(name: str):
        t = load_target(name)
        return render_template("tool_raw.html", **raw_context(t))

    @app.post("/t/<name>/tools/raw/start")
    @admin_required
    def tool_raw_start(name: str):
        t = load_target(name)
        f = request.form
        paths = _raw_paths(f)
        ctx = raw_context(t, paths)
        try:
            if ctx["problem"]:
                raise rawrun.RawRunError(ctx["problem"])
            if f.get("agree") != "1":
                raise rawrun.RawRunError("tick the box to confirm the owner agreed (it sends raw/malformed requests)")
            rawrun.start(cfg, t, base_url=ctx["base_url"], paths=paths, requests=[],
                         actor=g.user["username"], oversized=f.get("oversized") == "1",
                         discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.raw.start", target=t.name, count=len(paths))
            flash("Raw request probe started; the page refreshes while it runs.")
        except (rawrun.RawRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_raw", name=t.name))

    @app.post("/t/<name>/tools/raw/stop")
    @admin_required
    def tool_raw_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                rawrun.kill(cfg, t)
            else:
                rawrun.request_stop(cfg, t)
        except (rawrun.RawRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_raw", name=t.name))

    @app.post("/t/<name>/tools/raw/add")
    @login_required
    def tool_raw_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = rawrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished raw request probe to add.")
            return redirect(url_for("tool_raw", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Raw request probe: {st.get('label', '')}"
            v = store.add_text(t, rawrun.EVIDENCE, rawrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            rawrun.mark_added(cfg, t)
            flash(f"Added to {rawrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=rawrun.EVIDENCE))

    def host_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "Host header probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def host_context(t: tmod.Target, paths=None) -> dict:
        base_url, problem = host_base(t)
        cands, list_error = [], ""
        if base_url:
            try:
                cands = hostrun.candidates(cfg, t, base_url, paths or [])
            except hostrun.HostRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_katana": bool(_ev_latest(t, "katana-crawl")),
                "st": hostrun.status(cfg, t), "pause": cfg.pause, "kill_after": hostrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(hostrun.EVIDENCE)}

    @app.get("/t/<name>/tools/host")
    @login_required
    def tool_host(name: str):
        t = load_target(name)
        return render_template("tool_host.html", **host_context(t))

    @app.post("/t/<name>/tools/host/start")
    @admin_required
    def tool_host_start(name: str):
        t = load_target(name)
        f = request.form
        paths = _raw_paths(f)
        ctx = host_context(t, paths)
        try:
            if ctx["problem"]:
                raise hostrun.HostRunError(ctx["problem"])
            if f.get("agree") != "1":
                raise hostrun.HostRunError("tick the box to confirm the owner agreed (it sends forged-Host requests)")
            hostrun.start(cfg, t, base_url=ctx["base_url"], paths=paths, requests=[],
                          actor=g.user["username"], cache=f.get("cache") == "1",
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.host.start", target=t.name, count=len(paths))
            flash("Host header probe started; the page refreshes while it runs.")
        except (hostrun.HostRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_host", name=t.name))

    @app.post("/t/<name>/tools/host/stop")
    @admin_required
    def tool_host_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                hostrun.kill(cfg, t)
            else:
                hostrun.request_stop(cfg, t)
        except (hostrun.HostRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_host", name=t.name))

    @app.post("/t/<name>/tools/host/add")
    @login_required
    def tool_host_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = hostrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished Host header probe to add.")
            return redirect(url_for("tool_host", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Host header probe: {st.get('label', '')}"
            v = store.add_text(t, hostrun.EVIDENCE, hostrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            hostrun.mark_added(cfg, t)
            flash(f"Added to {hostrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=hostrun.EVIDENCE))

    def ssrf_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "SSRF probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def ssrf_context(t: tmod.Target, oob="") -> dict:
        base_url, problem = ssrf_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = ssrfrun.candidates(cfg, t, base_url, oob)
            except ssrfrun.SsrfRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "oob": oob,
                "st": ssrfrun.status(cfg, t), "pause": cfg.pause, "kill_after": ssrfrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(ssrfrun.EVIDENCE)}

    @app.get("/t/<name>/tools/ssrf")
    @login_required
    def tool_ssrf(name: str):
        t = load_target(name)
        return render_template("tool_ssrf.html", **ssrf_context(t, request.args.get("oob", "").strip()))

    @app.post("/t/<name>/tools/ssrf/start")
    @admin_required
    def tool_ssrf_start(name: str):
        t = load_target(name)
        f = request.form
        oob = (f.get("oob") or "").strip()
        ctx = ssrf_context(t, oob)
        try:
            if ctx["problem"]:
                raise ssrfrun.SsrfRunError(ctx["problem"])
            if not ctx["cands"]:
                raise ssrfrun.SsrfRunError("no URL/host-taking input found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise ssrfrun.SsrfRunError("tick the box to confirm the owner agreed (it points the server at internal targets)")
            ssrfrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          oob=oob, schemes=f.get("schemes") == "1", discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.ssrf.start", target=t.name, count=len(ctx["cands"]))
            flash("SSRF probe started; the page refreshes while it runs.")
        except (ssrfrun.SsrfRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_ssrf", name=t.name))

    @app.post("/t/<name>/tools/ssrf/stop")
    @admin_required
    def tool_ssrf_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                ssrfrun.kill(cfg, t)
            else:
                ssrfrun.request_stop(cfg, t)
        except (ssrfrun.SsrfRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_ssrf", name=t.name))

    @app.post("/t/<name>/tools/ssrf/add")
    @login_required
    def tool_ssrf_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = ssrfrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished SSRF probe to add.")
            return redirect(url_for("tool_ssrf", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"SSRF probe: {st.get('label', '')}"
            v = store.add_text(t, ssrfrun.EVIDENCE, ssrfrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            ssrfrun.mark_added(cfg, t)
            flash(f"Added to {ssrfrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=ssrfrun.EVIDENCE))

    def errh_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "error-handling probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def errh_context(t: tmod.Target) -> dict:
        base_url, problem = errh_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = errhrun.candidates(cfg, t, base_url)
            except errhrun.ErrhRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": errhrun.status(cfg, t), "pause": cfg.pause, "kill_after": errhrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(errhrun.EVIDENCE)}

    @app.get("/t/<name>/tools/errh")
    @login_required
    def tool_errh(name: str):
        t = load_target(name)
        return render_template("tool_errh.html", **errh_context(t))

    @app.post("/t/<name>/tools/errh/start")
    @admin_required
    def tool_errh_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = errh_context(t)
        try:
            if ctx["problem"]:
                raise errhrun.ErrhRunError(ctx["problem"])
            if not ctx["cands"]:
                raise errhrun.ErrhRunError("no endpoint found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise errhrun.ErrhRunError("tick the box to confirm the owner agreed (it sends broken input)")
            errhrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.errh.start", target=t.name, count=len(ctx["cands"]))
            flash("Error-handling probe started; the page refreshes while it runs.")
        except (errhrun.ErrhRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_errh", name=t.name))

    @app.post("/t/<name>/tools/errh/stop")
    @admin_required
    def tool_errh_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                errhrun.kill(cfg, t)
            else:
                errhrun.request_stop(cfg, t)
        except (errhrun.ErrhRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_errh", name=t.name))

    @app.post("/t/<name>/tools/errh/add")
    @login_required
    def tool_errh_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = errhrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished error-handling probe to add.")
            return redirect(url_for("tool_errh", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Error-handling probe: {st.get('label', '')}"
            v = store.add_text(t, errhrun.EVIDENCE, errhrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            errhrun.mark_added(cfg, t)
            flash(f"Added to {errhrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=errhrun.EVIDENCE))

    def redir_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "open-redirect probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def redir_context(t: tmod.Target) -> dict:
        base_url, problem = redir_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = redirrun.candidates(cfg, t, base_url)
            except redirrun.RedirRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": redirrun.status(cfg, t), "pause": cfg.pause, "kill_after": redirrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(redirrun.EVIDENCE)}

    @app.get("/t/<name>/tools/redir")
    @login_required
    def tool_redir(name: str):
        t = load_target(name)
        return render_template("tool_redir.html", **redir_context(t))

    @app.post("/t/<name>/tools/redir/start")
    @admin_required
    def tool_redir_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = redir_context(t)
        try:
            if ctx["problem"]:
                raise redirrun.RedirRunError(ctx["problem"])
            if not ctx["cands"]:
                raise redirrun.RedirRunError("no redirect-controlling input found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise redirrun.RedirRunError("tick the box to confirm the owner agreed (it sends crafted redirect values)")
            redirrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                           discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.redir.start", target=t.name, count=len(ctx["cands"]))
            flash("Open-redirect probe started; the page refreshes while it runs.")
        except (redirrun.RedirRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_redir", name=t.name))

    @app.post("/t/<name>/tools/redir/stop")
    @admin_required
    def tool_redir_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                redirrun.kill(cfg, t)
            else:
                redirrun.request_stop(cfg, t)
        except (redirrun.RedirRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_redir", name=t.name))

    @app.post("/t/<name>/tools/redir/add")
    @login_required
    def tool_redir_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = redirrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished open-redirect probe to add.")
            return redirect(url_for("tool_redir", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Open-redirect probe: {st.get('label', '')}"
            v = store.add_text(t, redirrun.EVIDENCE, redirrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            redirrun.mark_added(cfg, t)
            flash(f"Added to {redirrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=redirrun.EVIDENCE))

    def dom_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "DOM-XSS probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def dom_context(t: tmod.Target) -> dict:
        base_url, problem = dom_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl"))
        if base_url and has_src:
            try:
                cands = domrun.candidates(cfg, t, base_url)
            except domrun.DomxssRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": domrun.status(cfg, t), "pause": cfg.pause, "kill_after": domrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(domrun.EVIDENCE)}

    @app.get("/t/<name>/tools/domxss")
    @login_required
    def tool_domxss(name: str):
        t = load_target(name)
        return render_template("tool_domxss.html", **dom_context(t))

    @app.post("/t/<name>/tools/domxss/start")
    @admin_required
    def tool_domxss_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = dom_context(t)
        try:
            if ctx["problem"]:
                raise domrun.DomxssRunError(ctx["problem"])
            if not ctx["cands"]:
                raise domrun.DomxssRunError("no page found; collect katana-crawl first")
            if f.get("agree") != "1":
                raise domrun.DomxssRunError("tick the box to confirm the owner agreed (it drives a real XSS payload)")
            domrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                         discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.domxss.start", target=t.name, count=len(ctx["cands"]))
            flash("DOM-XSS probe started; the page refreshes while it runs.")
        except (domrun.DomxssRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_domxss", name=t.name))

    @app.post("/t/<name>/tools/domxss/stop")
    @admin_required
    def tool_domxss_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                domrun.kill(cfg, t)
            else:
                domrun.request_stop(cfg, t)
        except (domrun.DomxssRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_domxss", name=t.name))

    @app.post("/t/<name>/tools/domxss/add")
    @login_required
    def tool_domxss_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = domrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished DOM-XSS probe to add.")
            return redirect(url_for("tool_domxss", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"DOM-XSS probe: {st.get('label', '')}"
            v = store.add_text(t, domrun.EVIDENCE, domrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            domrun.mark_added(cfg, t)
            flash(f"Added to {domrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=domrun.EVIDENCE))

    def cres_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "resource-manipulation probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def cres_context(t: tmod.Target) -> dict:
        base_url, problem = cres_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl"))
        if base_url and has_src:
            try:
                cands = cresrun.candidates(cfg, t, base_url)
            except cresrun.CresRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": cresrun.status(cfg, t), "pause": cfg.pause, "kill_after": cresrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(cresrun.EVIDENCE)}

    @app.get("/t/<name>/tools/cres")
    @login_required
    def tool_cres(name: str):
        t = load_target(name)
        return render_template("tool_cres.html", **cres_context(t))

    @app.post("/t/<name>/tools/cres/start")
    @admin_required
    def tool_cres_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = cres_context(t)
        try:
            if ctx["problem"]:
                raise cresrun.CresRunError(ctx["problem"])
            if not ctx["cands"]:
                raise cresrun.CresRunError("no page found; collect katana-crawl first")
            if f.get("agree") != "1":
                raise cresrun.CresRunError("tick the box to confirm the owner agreed (it drives attacker input in a browser)")
            cresrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.cres.start", target=t.name, count=len(ctx["cands"]))
            flash("Resource-manipulation probe started; the page refreshes while it runs.")
        except (cresrun.CresRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_cres", name=t.name))

    @app.post("/t/<name>/tools/cres/stop")
    @admin_required
    def tool_cres_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                cresrun.kill(cfg, t)
            else:
                cresrun.request_stop(cfg, t)
        except (cresrun.CresRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_cres", name=t.name))

    @app.post("/t/<name>/tools/cres/add")
    @login_required
    def tool_cres_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = cresrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished resource-manipulation probe to add.")
            return redirect(url_for("tool_cres", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Resource-manipulation probe: {st.get('label', '')}"
            v = store.add_text(t, cresrun.EVIDENCE, cresrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            cresrun.mark_added(cfg, t)
            flash(f"Added to {cresrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=cresrun.EVIDENCE))

    def pmsg_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "postMessage confirmation needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def pmsg_context(t: tmod.Target) -> dict:
        base_url, problem = pmsg_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl"))
        if base_url and has_src:
            try:
                cands = pmsgrun.candidates(cfg, t, base_url)
            except pmsgrun.PmsgRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": pmsgrun.status(cfg, t), "pause": cfg.pause, "kill_after": pmsgrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(pmsgrun.EVIDENCE)}

    @app.get("/t/<name>/tools/pmsg")
    @login_required
    def tool_pmsg(name: str):
        t = load_target(name)
        return render_template("tool_pmsg.html", **pmsg_context(t))

    @app.post("/t/<name>/tools/pmsg/start")
    @admin_required
    def tool_pmsg_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = pmsg_context(t)
        try:
            if ctx["problem"]:
                raise pmsgrun.PmsgRunError(ctx["problem"])
            if not ctx["cands"]:
                raise pmsgrun.PmsgRunError("no page found; collect katana-crawl first")
            if f.get("agree") != "1":
                raise pmsgrun.PmsgRunError("tick the box to confirm the owner agreed (it sends a foreign-origin message)")
            pmsgrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.pmsg.start", target=t.name, count=len(ctx["cands"]))
            flash("postMessage confirm started; the page refreshes while it runs.")
        except (pmsgrun.PmsgRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_pmsg", name=t.name))

    @app.post("/t/<name>/tools/pmsg/stop")
    @admin_required
    def tool_pmsg_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                pmsgrun.kill(cfg, t)
            else:
                pmsgrun.request_stop(cfg, t)
        except (pmsgrun.PmsgRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_pmsg", name=t.name))

    @app.post("/t/<name>/tools/pmsg/add")
    @login_required
    def tool_pmsg_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = pmsgrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished postMessage confirm to add.")
            return redirect(url_for("tool_pmsg", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"postMessage confirm: {st.get('label', '')}"
            v = store.add_text(t, pmsgrun.EVIDENCE, pmsgrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            pmsgrun.mark_added(cfg, t)
            flash(f"Added to {pmsgrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=pmsgrun.EVIDENCE))

    def xssi_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "XSSI confirmation needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def xssi_context(t: tmod.Target) -> dict:
        base_url, problem = xssi_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = xssirun.candidates(cfg, t, base_url)
            except xssirun.XssiRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": xssirun.status(cfg, t), "pause": cfg.pause, "kill_after": xssirun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(xssirun.EVIDENCE)}

    @app.get("/t/<name>/tools/xssi")
    @login_required
    def tool_xssi(name: str):
        t = load_target(name)
        return render_template("tool_xssi.html", **xssi_context(t))

    @app.post("/t/<name>/tools/xssi/start")
    @admin_required
    def tool_xssi_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = xssi_context(t)
        try:
            if ctx["problem"]:
                raise xssirun.XssiRunError(ctx["problem"])
            if not ctx["cands"]:
                raise xssirun.XssiRunError("no JS/JSON endpoint in the capture; browse them and recapture first")
            if f.get("agree") != "1":
                raise xssirun.XssiRunError("tick the box to confirm the owner agreed (it pulls an authenticated endpoint cross-site)")
            xssirun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.xssi.start", target=t.name, count=len(ctx["cands"]))
            flash("XSSI confirm started; the page refreshes while it runs.")
        except (xssirun.XssiRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_xssi", name=t.name))

    @app.post("/t/<name>/tools/xssi/stop")
    @admin_required
    def tool_xssi_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                xssirun.kill(cfg, t)
            else:
                xssirun.request_stop(cfg, t)
        except (xssirun.XssiRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_xssi", name=t.name))

    @app.post("/t/<name>/tools/xssi/add")
    @login_required
    def tool_xssi_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = xssirun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished XSSI confirm to add.")
            return redirect(url_for("tool_xssi", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"XSSI confirm: {st.get('label', '')}"
            v = store.add_text(t, xssirun.EVIDENCE, xssirun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            xssirun.mark_added(cfg, t)
            flash(f"Added to {xssirun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=xssirun.EVIDENCE))

    def cors_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "CORS probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def cors_context(t: tmod.Target) -> dict:
        base_url, problem = cors_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = corsrun.candidates(cfg, t, base_url)
            except corsrun.CorsRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": corsrun.status(cfg, t),
                "kill_after": corsrun.KILL_AFTER, "confirm_ev": cat.evidence.get(corsrun.EVIDENCE)}

    @app.get("/t/<name>/tools/cors")
    @login_required
    def tool_cors(name: str):
        t = load_target(name)
        return render_template("tool_cors.html", **cors_context(t))

    @app.post("/t/<name>/tools/cors/start")
    @admin_required
    def tool_cors_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = cors_context(t)
        try:
            if ctx["problem"]:
                raise corsrun.CorsRunError(ctx["problem"])
            if not ctx["cands"]:
                raise corsrun.CorsRunError("no endpoint found; collect katana-crawl or har-browse first")
            corsrun.start(cfg, t, base_url=ctx["base_url"], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.cors.start", target=t.name, count=len(ctx["cands"]))
            flash("CORS probe started; the page refreshes while it runs.")
        except (corsrun.CorsRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_cors", name=t.name))

    @app.post("/t/<name>/tools/cors/stop")
    @admin_required
    def tool_cors_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                corsrun.kill(cfg, t)
            else:
                corsrun.request_stop(cfg, t)
        except (corsrun.CorsRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_cors", name=t.name))

    @app.post("/t/<name>/tools/cors/add")
    @login_required
    def tool_cors_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = corsrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished CORS probe to add.")
            return redirect(url_for("tool_cors", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"CORS probe: {st.get('label', '')}"
            v = store.add_text(t, corsrun.EVIDENCE, corsrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            corsrun.mark_added(cfg, t)
            flash(f"Added to {corsrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=corsrun.EVIDENCE))

    def cloud_context(t: tmod.Target, urls_text: str | None = None) -> dict:
        problem, allow = "", []
        if t.type != "fqdn":
            problem = "the cloud storage probe needs an FQDN target"
        else:
            try:
                scope = tmod.get_scope(db, t)
                probs = tmod.scope_problems(scope)
                if probs:
                    problem = "the scope record does not allow it yet: " + "; ".join(probs)
                allow = cloudrun.allowed_hosts(store, scope, t)
            except (tmod.TargetError, tmod.ScopeError) as e:
                problem = str(e)
        st = cloudrun.status(cfg, t)
        ownership = cloudrun.ownership_text(store, t) if t.type == "fqdn" else ""
        found_v, found_b = cloudrun.found(store, t) if t.type == "fqdn" else (None, [])
        confirmed_now = set(cloudrun.confirmed_hosts(ownership))
        for b in found_b:
            b["confirmed"] = b.get("host") in confirmed_now
        if urls_text is None:
            urls_text = (st or {}).get("urls_text") or "\n".join(cloudrun.cs.read_urls(ownership))
        return {"tab": "tools", "problem": problem, "urls_text": urls_text,
                "plan": cloudrun.plan(urls_text, allow) if urls_text.strip() else None,
                "confirmed": cloudrun.confirmed_hosts(ownership), "has_ownership": bool(ownership.strip()),
                "found_version": found_v, "found": found_b,
                "st": st, "kill_after": cloudrun.KILL_AFTER, "confirm_ev": cat.evidence.get(cloudrun.EVIDENCE),
                "allow": allow}

    @app.get("/t/<name>/tools/cloud")
    @login_required
    def tool_cloud(name: str):
        t = load_target(name)
        return render_template("tool_cloud.html", **cloud_context(t))

    @app.post("/t/<name>/tools/cloud/check")
    @admin_required
    def tool_cloud_check(name: str):
        t = load_target(name)
        return render_template("tool_cloud.html", **cloud_context(t, request.form.get("urls", "")))

    @app.post("/t/<name>/tools/cloud/start")
    @admin_required
    def tool_cloud_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = cloud_context(t, f.get("urls", ""))
        try:
            if ctx["problem"]:
                raise cloudrun.CloudRunError(ctx["problem"])
            st = cloudrun.start(cfg, t, urls_text=f.get("urls", ""), allow=ctx["allow"],
                                actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.cloud.start", target=t.name, buckets=st["label"])
            flash("Cloud storage probe started; the page refreshes while it runs.")
        except (cloudrun.CloudRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
            return render_template("tool_cloud.html", **ctx)
        return redirect(url_for("tool_cloud", name=t.name))

    @app.post("/t/<name>/tools/cloud/stop")
    @admin_required
    def tool_cloud_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                cloudrun.kill(cfg, t)
            else:
                cloudrun.request_stop(cfg, t)
        except (cloudrun.CloudRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_cloud", name=t.name))

    @app.post("/t/<name>/tools/cloud/confirm")
    @login_required
    def tool_cloud_confirm(name: str):
        """Record the buckets the owner confirmed (ticked from cloud-storage-urls, plus URLs
        added by hand) as a new cloud-storage-ownership version."""
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        f = request.form
        who = f.get("who", "").strip()
        found_v, found_b = cloudrun.found(store, t)
        urls = []
        for i in f.getlist("bucket"):
            if i.isdigit() and int(i) < len(found_b):
                urls += [u for u in found_b[int(i)].get("urls") or [] if u not in urls]
        manual = [u for u in cloudrun.cs.read_urls(f.get("extra", "")) if cloudrun.cs.parse(u)]
        skipped = [u for u in cloudrun.cs.read_urls(f.get("extra", "")) if not cloudrun.cs.parse(u)]
        urls += [u.split("?", 1)[0] for u in manual if u.split("?", 1)[0] not in urls]
        if not who:
            flash("Write who confirmed the buckets, and when (for example: owner's name, 2026-12-06 e-mail).")
        elif not urls:
            flash("Tick a bucket or add a storage URL by hand.")
        else:
            try:
                before = set(cloudrun.cs.read_urls(cloudrun.ownership_text(store, t)))
                urls = [u for u in urls if u not in before]
                if not urls:
                    flash("Every URL given is already recorded in cloud-storage-ownership.")
                    return redirect(url_for("tool_cloud", name=t.name))
                v = store.add_text(t, cloudrun.OWNERSHIP, cloudrun.ownership_record(urls, who, found_v),
                                   f"Buckets confirmed by the owner ({who})", g.user["username"])
                flash(f"Recorded {len(urls)} URL(s) in {cloudrun.OWNERSHIP} (version {v.version}); "
                      "their hosts are now probed." + (f" Not storage URLs, left out: {', '.join(skipped)}"
                                                        if skipped else ""))
            except evmod.EvidenceError as e:
                flash(f"Not recorded: {e}")
        return redirect(url_for("tool_cloud", name=t.name))

    @app.post("/t/<name>/tools/cloud/add")
    @login_required
    def tool_cloud_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = cloudrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished cloud storage probe to add.")
            return redirect(url_for("tool_cloud", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Cloud storage probe: {st.get('label', '')}"
            v = store.add_text(t, cloudrun.EVIDENCE, cloudrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            cloudrun.mark_added(cfg, t)
            flash(f"Added to {cloudrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=cloudrun.EVIDENCE))

    def ws_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "WebSocket probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def ws_context(t: tmod.Target) -> dict:
        base_url, problem = ws_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "site-assets"))
        if base_url and has_src:
            try:
                cands = wsrun.candidates(cfg, t, base_url)
            except wsrun.WsRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": wsrun.status(cfg, t),
                "kill_after": wsrun.KILL_AFTER, "confirm_ev": cat.evidence.get(wsrun.EVIDENCE)}

    @app.get("/t/<name>/tools/ws")
    @login_required
    def tool_ws(name: str):
        t = load_target(name)
        return render_template("tool_ws.html", **ws_context(t))

    @app.post("/t/<name>/tools/ws/start")
    @admin_required
    def tool_ws_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = ws_context(t)
        try:
            if ctx["problem"]:
                raise wsrun.WsRunError(ctx["problem"])
            if not ctx["cands"]:
                raise wsrun.WsRunError("no ws(s):// endpoint found; collect site-assets first")
            wsrun.start(cfg, t, base_url=ctx["base_url"], actor=g.user["username"],
                        discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.ws.start", target=t.name, count=len(ctx["cands"]))
            flash("WebSocket probe started; the page refreshes while it runs.")
        except (wsrun.WsRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_ws", name=t.name))

    @app.post("/t/<name>/tools/ws/stop")
    @admin_required
    def tool_ws_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                wsrun.kill(cfg, t)
            else:
                wsrun.request_stop(cfg, t)
        except (wsrun.WsRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_ws", name=t.name))

    @app.post("/t/<name>/tools/ws/add")
    @login_required
    def tool_ws_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = wsrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished WebSocket probe to add.")
            return redirect(url_for("tool_ws", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"WebSocket probe: {st.get('label', '')}"
            v = store.add_text(t, wsrun.EVIDENCE, wsrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            wsrun.mark_added(cfg, t)
            flash(f"Added to {wsrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=wsrun.EVIDENCE))

    def cj_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "clickjacking probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def cj_context(t: tmod.Target) -> dict:
        base_url, problem = cj_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl"))
        if base_url and has_src:
            try:
                cands = cjrun.candidates(cfg, t, base_url)
            except cjrun.ClickjackRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": cjrun.status(cfg, t), "pause": cfg.pause, "kill_after": cjrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(cjrun.EVIDENCE)}

    @app.get("/t/<name>/tools/clickjack")
    @login_required
    def tool_clickjack(name: str):
        t = load_target(name)
        return render_template("tool_clickjack.html", **cj_context(t))

    @app.post("/t/<name>/tools/clickjack/start")
    @admin_required
    def tool_clickjack_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = cj_context(t)
        try:
            if ctx["problem"]:
                raise cjrun.ClickjackRunError(ctx["problem"])
            if not ctx["cands"]:
                raise cjrun.ClickjackRunError("no page found; collect katana-crawl first")
            cjrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                        discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.clickjack.start", target=t.name, count=len(ctx["cands"]))
            flash("Clickjacking probe started; the page refreshes while it runs.")
        except (cjrun.ClickjackRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_clickjack", name=t.name))

    @app.post("/t/<name>/tools/clickjack/stop")
    @admin_required
    def tool_clickjack_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                cjrun.kill(cfg, t)
            else:
                cjrun.request_stop(cfg, t)
        except (cjrun.ClickjackRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_clickjack", name=t.name))

    @app.post("/t/<name>/tools/clickjack/add")
    @login_required
    def tool_clickjack_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = cjrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished clickjacking probe to add.")
            return redirect(url_for("tool_clickjack", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Clickjacking probe: {st.get('label', '')}"
            v = store.add_text(t, cjrun.EVIDENCE, cjrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            cjrun.mark_added(cfg, t)
            flash(f"Added to {cjrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=cjrun.EVIDENCE))

    def busl_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "validation probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def busl_context(t: tmod.Target) -> dict:
        base_url, problem = busl_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = buslrun.candidates(cfg, t, base_url)
            except buslrun.BuslRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": buslrun.status(cfg, t), "pause": cfg.pause, "kill_after": buslrun.KILL_AFTER,
                "confirm_ev": cat.evidence.get(buslrun.EVIDENCE)}

    @app.get("/t/<name>/tools/busl")
    @login_required
    def tool_busl(name: str):
        t = load_target(name)
        return render_template("tool_busl.html", **busl_context(t))

    @app.post("/t/<name>/tools/busl/start")
    @admin_required
    def tool_busl_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = busl_context(t)
        try:
            if ctx["problem"]:
                raise buslrun.BuslRunError(ctx["problem"])
            if not ctx["cands"]:
                raise buslrun.BuslRunError("no form with client constraints found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise buslrun.BuslRunError("tick the box to confirm the owner agreed (submitting forms may change state)")
            buslrun.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.busl.start", target=t.name, count=len(ctx["cands"]))
            flash("Validation probe started; the page refreshes while it runs.")
        except (buslrun.BuslRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_busl", name=t.name))

    @app.post("/t/<name>/tools/busl/stop")
    @admin_required
    def tool_busl_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                buslrun.kill(cfg, t)
            else:
                buslrun.request_stop(cfg, t)
        except (buslrun.BuslRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_busl", name=t.name))

    @app.post("/t/<name>/tools/busl/add")
    @login_required
    def tool_busl_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = buslrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished validation probe to add.")
            return redirect(url_for("tool_busl", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Validation probe: {st.get('label', '')}"
            v = store.add_text(t, buslrun.EVIDENCE, buslrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            buslrun.mark_added(cfg, t)
            flash(f"Added to {buslrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=buslrun.EVIDENCE))

    def busl3_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "integrity probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def busl3_context(t: tmod.Target) -> dict:
        base_url, problem = busl3_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = busl3run.candidates(cfg, t, base_url)
            except busl3run.Busl3RunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src,
                "st": busl3run.status(cfg, t), "pause": cfg.pause, "kill_after": busl3run.KILL_AFTER,
                "confirm_ev": cat.evidence.get(busl3run.EVIDENCE)}

    @app.get("/t/<name>/tools/busl3")
    @login_required
    def tool_busl3(name: str):
        t = load_target(name)
        return render_template("tool_busl3.html", **busl3_context(t))

    @app.post("/t/<name>/tools/busl3/start")
    @admin_required
    def tool_busl3_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = busl3_context(t)
        try:
            if ctx["problem"]:
                raise busl3run.Busl3RunError(ctx["problem"])
            if not ctx["cands"]:
                raise busl3run.Busl3RunError("no request with a signed token found; collect har-browse first")
            if f.get("agree") != "1":
                raise busl3run.Busl3RunError("tick the box to confirm the owner agreed (resending requests may change state)")
            busl3run.start(cfg, t, base_url=ctx["base_url"], requests=[], actor=g.user["username"],
                           discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.busl3.start", target=t.name, count=len(ctx["cands"]))
            flash("Integrity probe started; the page refreshes while it runs.")
        except (busl3run.Busl3RunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_busl3", name=t.name))

    @app.post("/t/<name>/tools/busl3/stop")
    @admin_required
    def tool_busl3_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                busl3run.kill(cfg, t)
            else:
                busl3run.request_stop(cfg, t)
        except (busl3run.Busl3RunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_busl3", name=t.name))

    @app.post("/t/<name>/tools/busl3/add")
    @login_required
    def tool_busl3_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = busl3run.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished integrity probe to add.")
            return redirect(url_for("tool_busl3", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Integrity probe: {st.get('label', '')}"
            v = store.add_text(t, busl3run.EVIDENCE, busl3run.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            busl3run.mark_added(cfg, t)
            flash(f"Added to {busl3run.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=busl3run.EVIDENCE))

    def _chosen_requests(f, cands: list[dict]) -> list[int]:
        """The ticked request numbers (Race / Usage-limit / Misuse probes); empty when none is
        ticked or any ticked value is not one of the listed candidates."""
        valid = {c["n"] for c in cands}
        raw = set(f.getlist("request"))
        chosen = sorted({int(x) for x in raw if x.isdigit() and int(x) in valid})
        return chosen if len(chosen) == len(raw) else []

    def timing_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "race probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def timing_context(t: tmod.Target) -> dict:
        base_url, problem = timing_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = timingrun.candidates(cfg, t, base_url)
            except timingrun.TimingRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": timingrun.status(cfg, t),
                "default_count": timingrun.DEFAULT_COUNT, "max_count": timingrun.MAX_COUNT,
                "kill_after": timingrun.KILL_AFTER, "confirm_ev": cat.evidence.get(timingrun.EVIDENCE)}

    @app.get("/t/<name>/tools/timing")
    @login_required
    def tool_timing(name: str):
        t = load_target(name)
        return render_template("tool_timing.html", **timing_context(t))

    @app.post("/t/<name>/tools/timing/start")
    @admin_required
    def tool_timing_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = timing_context(t)
        try:
            if ctx["problem"]:
                raise timingrun.TimingRunError(ctx["problem"])
            if not ctx["cands"]:
                raise timingrun.TimingRunError("no state-changing request found; collect har-browse first")
            if f.get("agree") != "1":
                raise timingrun.TimingRunError("tick the box to confirm the owner agreed (a race performs the action)")
            try:
                count = int(f.get("count") or timingrun.DEFAULT_COUNT)
            except ValueError:
                raise timingrun.TimingRunError("the count must be a number")
            chosen = _chosen_requests(f, ctx["cands"])
            if not chosen:
                raise timingrun.TimingRunError("tick one or more of the listed requests")
            timingrun.start(cfg, t, base_url=ctx["base_url"], requests=chosen, count=count,
                            actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.timing.start", target=t.name, count=count,
                         requests=",".join(map(str, chosen)))
            flash("Race probe started; the page refreshes while it runs.")
        except (timingrun.TimingRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_timing", name=t.name))

    @app.post("/t/<name>/tools/timing/stop")
    @admin_required
    def tool_timing_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                timingrun.kill(cfg, t)
            else:
                timingrun.request_stop(cfg, t)
        except (timingrun.TimingRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_timing", name=t.name))

    @app.post("/t/<name>/tools/timing/add")
    @login_required
    def tool_timing_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = timingrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished race probe to add.")
            return redirect(url_for("tool_timing", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Race probe: {st.get('label', '')}"
            v = store.add_text(t, timingrun.EVIDENCE, timingrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            timingrun.mark_added(cfg, t)
            flash(f"Added to {timingrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=timingrun.EVIDENCE))

    def limit_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "usage-limit probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def limit_context(t: tmod.Target) -> dict:
        base_url, problem = limit_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = limitrun.candidates(cfg, t, base_url)
            except limitrun.LimitRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": limitrun.status(cfg, t),
                "default_repeat": limitrun.DEFAULT_REPEAT, "max_repeat": limitrun.MAX_REPEAT,
                "kill_after": limitrun.KILL_AFTER, "confirm_ev": cat.evidence.get(limitrun.EVIDENCE)}

    @app.get("/t/<name>/tools/limit")
    @login_required
    def tool_limit(name: str):
        t = load_target(name)
        return render_template("tool_limit.html", **limit_context(t))

    @app.post("/t/<name>/tools/limit/start")
    @admin_required
    def tool_limit_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = limit_context(t)
        try:
            if ctx["problem"]:
                raise limitrun.LimitRunError(ctx["problem"])
            if not ctx["cands"]:
                raise limitrun.LimitRunError("no state-changing request found; collect har-browse first")
            if f.get("agree") != "1":
                raise limitrun.LimitRunError("tick the box to confirm the owner agreed (repeating performs the action)")
            try:
                repeat = int(f.get("repeat") or limitrun.DEFAULT_REPEAT)
            except ValueError:
                raise limitrun.LimitRunError("the repeat count must be a number")
            chosen = _chosen_requests(f, ctx["cands"])
            if not chosen:
                raise limitrun.LimitRunError("tick one or more of the listed requests")
            limitrun.start(cfg, t, base_url=ctx["base_url"], requests=chosen, repeat=repeat,
                           reset_session=f.get("reset") == "1", actor=g.user["username"],
                           discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.limit.start", target=t.name, count=repeat,
                         requests=",".join(map(str, chosen)))
            flash("Usage-limit probe started; the page refreshes while it runs.")
        except (limitrun.LimitRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_limit", name=t.name))

    @app.post("/t/<name>/tools/limit/stop")
    @admin_required
    def tool_limit_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                limitrun.kill(cfg, t)
            else:
                limitrun.request_stop(cfg, t)
        except (limitrun.LimitRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_limit", name=t.name))

    @app.post("/t/<name>/tools/limit/add")
    @login_required
    def tool_limit_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = limitrun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished usage-limit probe to add.")
            return redirect(url_for("tool_limit", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Usage-limit probe: {st.get('label', '')}"
            v = store.add_text(t, limitrun.EVIDENCE, limitrun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            limitrun.mark_added(cfg, t)
            flash(f"Added to {limitrun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=limitrun.EVIDENCE))

    def misuse_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "misuse probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def misuse_context(t: tmod.Target) -> dict:
        base_url, problem = misuse_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = misuserun.candidates(cfg, t, base_url)
            except misuserun.MisuseRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": misuserun.status(cfg, t),
                "default_burst": misuserun.DEFAULT_BURST, "max_burst": misuserun.MAX_BURST,
                "kill_after": misuserun.KILL_AFTER, "confirm_ev": cat.evidence.get(misuserun.EVIDENCE)}

    @app.get("/t/<name>/tools/misuse")
    @login_required
    def tool_misuse(name: str):
        t = load_target(name)
        return render_template("tool_misuse.html", **misuse_context(t))

    @app.post("/t/<name>/tools/misuse/start")
    @admin_required
    def tool_misuse_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = misuse_context(t)
        try:
            if ctx["problem"]:
                raise misuserun.MisuseRunError(ctx["problem"])
            if not ctx["cands"]:
                raise misuserun.MisuseRunError("no request found; collect har-browse first")
            if f.get("agree") != "1":
                raise misuserun.MisuseRunError("tick the box to confirm the owner agreed (a burst is a load test)")
            try:
                burst = int(f.get("burst") or misuserun.DEFAULT_BURST)
            except ValueError:
                raise misuserun.MisuseRunError("the burst size must be a number")
            chosen = _chosen_requests(f, ctx["cands"])
            if not chosen:
                raise misuserun.MisuseRunError("tick one or more of the listed requests")
            misuserun.start(cfg, t, base_url=ctx["base_url"], requests=chosen, burst=burst,
                            bot_ua=f.get("bot_ua") == "1", actor=g.user["username"],
                            discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.misuse.start", target=t.name, count=burst,
                         requests=",".join(map(str, chosen)))
            flash("Misuse probe started; the page refreshes while it runs.")
        except (misuserun.MisuseRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_misuse", name=t.name))

    @app.post("/t/<name>/tools/misuse/stop")
    @admin_required
    def tool_misuse_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                misuserun.kill(cfg, t)
            else:
                misuserun.request_stop(cfg, t)
        except (misuserun.MisuseRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_misuse", name=t.name))

    @app.post("/t/<name>/tools/misuse/add")
    @login_required
    def tool_misuse_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = misuserun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished misuse probe to add.")
            return redirect(url_for("tool_misuse", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"Misuse probe: {st.get('label', '')}"
            v = store.add_text(t, misuserun.EVIDENCE, misuserun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            misuserun.mark_added(cfg, t)
            flash(f"Added to {misuserun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=misuserun.EVIDENCE))

    def htmli_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "HTML-injection probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def htmli_context(t: tmod.Target) -> dict:
        base_url, problem = htmli_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = htmlirun.candidates(cfg, t, base_url)
            except htmlirun.HtmliRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": htmlirun.status(cfg, t),
                "kill_after": htmlirun.KILL_AFTER, "confirm_ev": cat.evidence.get(htmlirun.EVIDENCE)}

    @app.get("/t/<name>/tools/htmli")
    @login_required
    def tool_htmli(name: str):
        t = load_target(name)
        return render_template("tool_htmli.html", **htmli_context(t))

    @app.post("/t/<name>/tools/htmli/start")
    @admin_required
    def tool_htmli_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = htmli_context(t)
        try:
            if ctx["problem"]:
                raise htmlirun.HtmliRunError(ctx["problem"])
            if not ctx["cands"]:
                raise htmlirun.HtmliRunError("no reflected parameter or form found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise htmlirun.HtmliRunError("tick the box to confirm the owner agreed (injecting into a form submits it)")
            htmlirun.start(cfg, t, base_url=ctx["base_url"], confirm=f.get("confirm") == "1",
                           actor=g.user["username"], discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.htmli.start", target=t.name, count=len(ctx["cands"]))
            flash("HTML-injection probe started; the page refreshes while it runs.")
        except (htmlirun.HtmliRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_htmli", name=t.name))

    @app.post("/t/<name>/tools/htmli/stop")
    @admin_required
    def tool_htmli_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                htmlirun.kill(cfg, t)
            else:
                htmlirun.request_stop(cfg, t)
        except (htmlirun.HtmliRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_htmli", name=t.name))

    @app.post("/t/<name>/tools/htmli/add")
    @login_required
    def tool_htmli_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = htmlirun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished HTML-injection probe to add.")
            return redirect(url_for("tool_htmli", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"HTML injection probe: {st.get('label', '')}"
            v = store.add_text(t, htmlirun.EVIDENCE, htmlirun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            htmlirun.mark_added(cfg, t)
            flash(f"Added to {htmlirun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=htmlirun.EVIDENCE))

    def cssi_base(t: tmod.Target):
        if t.type != "fqdn":
            return "", "CSS-injection probing needs an FQDN target"
        try:
            scope = tmod.get_scope(db, t)
            base_url = scope.base_url or f"https://{t.name}"
            probs = tmod.scope_problems(scope)
            if probs:
                return base_url, "the scope record does not allow it yet: " + "; ".join(probs)
            tmod.check_command(t, scope, [base_url + "/"], passive=False)
            return base_url, ""
        except (tmod.TargetError, tmod.ScopeError) as e:
            return "", str(e)

    def cssi_context(t: tmod.Target) -> dict:
        base_url, problem = cssi_base(t)
        cands, list_error = [], ""
        has_src = bool(_ev_latest(t, "katana-crawl") or _ev_latest(t, "har-browse"))
        if base_url and has_src:
            try:
                cands = cssirun.candidates(cfg, t, base_url)
            except cssirun.CssiRunError as e:
                list_error = str(e)
        return {"tab": "tools", "problem": problem, "base_url": base_url, "cands": cands,
                "list_error": list_error, "has_src": has_src, "st": cssirun.status(cfg, t),
                "kill_after": cssirun.KILL_AFTER, "confirm_ev": cat.evidence.get(cssirun.EVIDENCE)}

    @app.get("/t/<name>/tools/cssi")
    @login_required
    def tool_cssi(name: str):
        t = load_target(name)
        return render_template("tool_cssi.html", **cssi_context(t))

    @app.post("/t/<name>/tools/cssi/start")
    @admin_required
    def tool_cssi_start(name: str):
        t = load_target(name)
        f = request.form
        ctx = cssi_context(t)
        try:
            if ctx["problem"]:
                raise cssirun.CssiRunError(ctx["problem"])
            if not ctx["cands"]:
                raise cssirun.CssiRunError("no reflected parameter or form found; collect katana-crawl or har-browse first")
            if f.get("agree") != "1":
                raise cssirun.CssiRunError("tick the box to confirm the owner agreed (injecting into a form submits it)")
            cssirun.start(cfg, t, base_url=ctx["base_url"], actor=g.user["username"],
                          discard=f.get("discard") == "1")
            with db.tx() as conn:
                db.audit(conn, g.user["username"], "tool.cssi.start", target=t.name, count=len(ctx["cands"]))
            flash("CSS-injection probe started; the page refreshes while it runs.")
        except (cssirun.CssiRunError, ValueError, tmod.ScopeError, tmod.TargetError) as e:
            flash(f"Not started: {e}")
        return redirect(url_for("tool_cssi", name=t.name))

    @app.post("/t/<name>/tools/cssi/stop")
    @admin_required
    def tool_cssi_stop(name: str):
        t = load_target(name)
        try:
            if request.form.get("how") == "kill":
                cssirun.kill(cfg, t)
            else:
                cssirun.request_stop(cfg, t)
        except (cssirun.CssiRunError, OSError) as e:
            flash(str(e))
        return redirect(url_for("tool_cssi", name=t.name))

    @app.post("/t/<name>/tools/cssi/add")
    @login_required
    def tool_cssi_add(name: str):
        t = load_target(name)
        if not users.can_write(g.user):
            abort(403)
        st = cssirun.status(cfg, t)
        if not st or st.get("running") or not st.get("finished"):
            flash("No finished CSS-injection probe to add.")
            return redirect(url_for("tool_cssi", name=t.name))
        try:
            caption = request.form.get("caption", "").strip() or f"CSS injection probe: {st.get('label', '')}"
            v = store.add_text(t, cssirun.EVIDENCE, cssirun.result_text(cfg, t), caption, g.user["username"], inputs=st.get("inputs"))
            cssirun.mark_added(cfg, t)
            flash(f"Added to {cssirun.EVIDENCE} (version {v.version}).")
        except evmod.EvidenceError as e:
            flash(f"Not added: {e}")
        return redirect(url_for("evidence_page", name=t.name, eid=cssirun.EVIDENCE))

    @app.route("/t/<name>/tools/replay", methods=["GET", "POST"])
    @login_required
    def tool_replay(name: str):
        t = load_target(name)
        f = request.form
        ev = target_evidence(t, (f.get("ev") or request.args.get("ev", "")).strip())
        ctx = {"tab": "tools", "form": f, "req": None, "error": "", "resp": None, "send_error": "",
               "scope_error": "", "proxy": cfg.http_proxy, "ev": ev, "saved": None, "pending": "",
               "caption": ""}
        if request.method == "GET":
            if request.args.get("zap_alert", "").isdigit():      # the request ZAP sent, Cookie removed
                try:
                    a = zap_report.alert(db, t, int(request.args["zap_alert"]))
                    if a["request"]:
                        ctx["form"] = {"raw": a["request"]}
                        ctx["from_zap"] = a
                    else:
                        flash("This ZAP alert has no request in the report (import a traditional-json-plus report).")
                except zap_report.ZapReportError as e:
                    flash(str(e))
            return render_template("tool_replay.html", **ctx)
        raw = f.get("raw", "")
        if len(raw) > MAX_RAW:
            ctx["error"] = f"the request is longer than {MAX_RAW // 1024} KB"
            return render_template("tool_replay.html", **ctx), 400
        try:
            base = rp.load(raw.encode("utf-8"), f.get("scheme") or None, int(f.get("item") or 1))
            req = rp.apply(base, method=f.get("method", "").strip(), path=f.get("path", "").strip(),
                           headers=_lines(f.get("headers", "")), cookies=_lines(f.get("cookies", "")),
                           no_cookies=f.get("no_cookies") == "1", params=_lines(f.get("params", "")),
                           body=f.get("body").replace("\r\n", "\n").encode("utf-8") if f.get("replace_body") == "1" else None)
        except (rp.ReplayError, ValueError) as e:
            ctx["error"] = str(e)
            return render_template("tool_replay.html", **ctx), 400
        ctx["req"] = req
        ctx["raw_out"] = req.raw().decode("utf-8", "replace")
        ctx["curl"] = rp.to_curl(req, cfg.http_proxy)
        ctx["python"] = rp.to_python(req)
        ctx["cli"] = _cli(f)
        try:
            tmod.check_command(t, tmod.get_scope(db, t), [f"{req.scheme}://{_hostport(req)}/"], passive=False)
        except (tmod.ScopeError, tmod.TargetError) as e:
            ctx["scope_error"] = str(e)
        if f.get("action") == "save":
            if not users.can_write(g.user):
                abort(403)
            if not ev:
                abort(400, "no evidence to add to")
            try:
                item, path = read_pending(cfg, t, f.get("pending", ""), ev.id)
                v = store.add_text(t, ev.id, item["text"], f.get("caption", "").strip() or item["caption"],
                                   g.user["username"])
                path.unlink(missing_ok=True)
                ctx["saved"] = v.version
            except (evmod.EvidenceError, ValueError) as e:
                ctx["send_error"] = f"not added: {e}"
                return render_template("tool_replay.html", **ctx), 400
            return render_template("tool_replay.html", **ctx)
        if f.get("action") != "send":
            return render_template("tool_replay.html", **ctx)
        if not users.can_write(g.user):
            abort(403)
        if ctx["scope_error"]:
            ctx["send_error"] = "not sent: " + ctx["scope_error"]
            return render_template("tool_replay.html", **ctx), 403
        if not req.safe and f.get("agree") != "1":
            ctx["send_error"] = (f"not sent: {req.method} may change the target; tick the box to confirm "
                                 "the owner agreed to such requests")
            return render_template("tool_replay.html", **ctx), 400
        try:
            resp = rp.send(req, proxy=cfg.http_proxy)
            ctx["resp"] = resp
            ctx["resp_body"] = rp.body_preview(resp.body, SHOW_BODY)
            status = resp.status
        except (OSError, http.client.HTTPException) as e:
            ctx["send_error"] = f"no answer: {e.__class__.__name__}: {e}"
            status = None
        with db.tx() as conn:
            db.audit(conn, g.user["username"], "tool.replay", target=t.name, method=req.method, url=req.url,
                     status=status)
        if ev:
            result = f"{status} {ctx['resp'].reason}" if status else "no answer"
            ctx["caption"] = f"Replay: {req.method} {req.url} -> {result}"
            text = evidence_text(req, ctx["resp"], ctx["send_error"], g.user["username"], cfg.http_proxy)
            ctx["pending"] = put_pending(cfg, t, ev.id, text, ctx["caption"])
        return render_template("tool_replay.html", **ctx)


def _pending_dir(cfg: Config, t: tmod.Target) -> Path:
    return tmod.evidence_dir(cfg, t) / PENDING


def put_pending(cfg: Config, t: tmod.Target, eid: str, text: str, caption: str) -> str:
    """Keep a replay result until the tester adds it (or not); returns its token.
    Results older than a day are removed on the way."""
    d = _pending_dir(cfg, t)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = time.time()
    for old in d.glob("*.json"):
        try:
            if now - old.stat().st_mtime > PENDING_TTL:
                old.unlink()
        except OSError:
            pass
    token = secrets.token_hex(16)
    fd = os.open(d / f"{token}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"ev": eid, "text": text, "caption": caption}, fh)
    return token


def read_pending(cfg: Config, t: tmod.Target, token: str, eid: str) -> tuple[dict, Path]:
    """The kept result for this evidence and its file (ValueError when gone)."""
    if not _TOKEN_RE.fullmatch(token or ""):
        raise ValueError("no replay result to add; send the request first")
    p = _pending_dir(cfg, t) / f"{token}.json"
    try:
        item = json.loads(p.read_text())
    except (OSError, ValueError):
        raise ValueError("the replay result is gone (already added, or older than a day); send it again") from None
    if item.get("ev") != eid:
        raise ValueError("the replay result was made for another evidence")
    return item, p


def evidence_text(req: rp.Request, resp: rp.Response | None, error: str, actor: str, proxy: str) -> str:
    """The request as sent and the response, as one text item (cut to fit the 1 MB text limit)."""
    head = (f"# wstg replay: {req.method} {req.url}\n# sent {dbmod.utcnow()} by {actor}"
            + (f" via {proxy}" if proxy else "") + "\n\n## Request\n\n")
    text = head + req.raw().decode("utf-8", "replace") + "\n\n## Response\n\n"
    if resp is None:
        return text + (error or "no answer") + "\n"
    text += f"# {resp.summary()}\n" + resp.raw_head() + "\n"
    room = evmod.MAX_TEXT_BYTES - len(text.encode()) - 200
    body = resp.body
    if len(body) > room:
        return text + body[:max(room, 0)].decode("utf-8", "replace") + f"\n... {len(body) - max(room, 0)} more bytes not kept\n"
    return text + body.decode("utf-8", "replace") + "\n"


def _hostport(req: rp.Request) -> str:
    host = f"[{req.host}]" if ":" in req.host else req.host
    return f"{host}:{req.port}"


def _cli(f) -> str:
    """The wstg-replay command line for the changes in the form (the request saved as request.txt)."""
    parts = ["wstg-replay", "request.txt"]
    if f.get("scheme"):
        parts += ["--scheme", f.get("scheme")]
    if (f.get("item") or "1") != "1":
        parts += ["--item", f.get("item")]
    if f.get("method", "").strip():
        parts += ["-X", f.get("method").strip()]
    if f.get("path", "").strip():
        parts += ["--path", f.get("path").strip()]
    for h in _lines(f.get("headers", "")):
        parts += ["-H", h]
    if f.get("no_cookies") == "1":
        parts.append("--no-cookies")
    for c in _lines(f.get("cookies", "")):
        parts += ["--cookie", c]
    if f.get("replace_body") == "1":
        parts += ["--body", f.get("body", "").replace("\r\n", "\n")]
    for p in _lines(f.get("params", "")):
        parts += ["-p", p]
    return " ".join(shlex.quote(p) for p in parts)
