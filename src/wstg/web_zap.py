"""Scanners tab > ZAP: generate the plan, approve it, run it, read the report, decide its
alerts, make alertFilter entries.

URLs under /t/<target>/scanners/zap (the old /t/<target>/tools/zap pages redirect here). Every POST is admin-only (and CSRF-checked by the app);
the approved plan can be downloaded by any signed-in user, nothing else can.
"""
from __future__ import annotations

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import tags as tagmod
from . import targets as tmod
from . import runner as rmod
from . import zap_ai, zap_parts, zap_report, zap_run, zap_session, zapgen
from .config import Config
from .web import admin_required, login_required

MAX_REPORT_BYTES = 45 * 1024 * 1024
_ERRORS = (zapgen.ZapError, zap_report.ZapReportError, zap_ai.ZapAiError, zap_run.ZapRunError,
           evmod.EvidenceError, tmod.TargetError)


def register(app: Flask, cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store) -> None:

    def load_target(name: str) -> tmod.Target:
        t = tmod.get(db, name)
        if not t:
            abort(404)
        g.target = t
        session["target"] = t.name
        return t

    def back(t: tmod.Target, anchor: str = ""):
        return redirect(url_for("scanner_zap", name=t.name) + (f"#{anchor}" if anchor else ""))

    @app.get("/t/<name>/tools/zap")
    @app.get("/t/<name>/tools/zap/approved.yaml")
    def scanner_zap_moved(name: str):
        """ZAP moved from Tools to Scanners (2026-12-06): keep old links and bookmarks working."""
        rest = request.path.split("/tools/zap", 1)[1]
        return redirect(f"/t/{name}/scanners/zap{rest}" + (f"?{request.query_string.decode()}"
                                                            if request.query_string else ""), code=301)

    def _probes_again(t: tmod.Target) -> tuple[list[catmod.Evidence], list[catmod.Evidence]]:
        """(collected probes that read an older zap-report or none, probes that read it but
        were never collected): the first are queued by "Collect again with the ZAP results"."""
        reads = rmod.dependents(cat.evidence, ("zap-report",))
        redo = rmod.stale_plan(cat, store, cfg, t, "full", from_ids=("zap-report",), agreed=True)[0]
        not_yet = [cat.evidence[i] for i in sorted(reads) if cat.evidence[i].kind == "auto"
                   and cat.evidence[i].target_type == t.type and store.load(t.name, i) is None]
        return redo, not_yet

    @app.get("/t/<name>/scanners/zap")
    @login_required
    def scanner_zap(name: str):
        t = load_target(name)
        problem, prompt, prompt_error = "", "", ""
        if t.type != "fqdn":
            problem = "a ZAP plan needs an FQDN target"
        else:
            try:
                scope = tmod.get_scope(db, t)
                probs = tmod.scope_problems(scope)
                if probs:
                    problem = "the scope record does not allow it yet: " + "; ".join(probs)
            except tmod.TargetError as e:
                problem = str(e)
        if not zapgen.template_path(cfg).is_file():
            problem = problem or f"ZAP template not found: {zapgen.template_path(cfg)} (set WSTG_ZAP_TEMPLATE)"
        proposed, approved = zapgen.current(db, t, "proposed"), zapgen.current(db, t, "approved")
        diff_lines, diff_label = [], ""
        if proposed:
            old, diff_label = zapgen.baseline(cfg, db, t)
            if diff_label:
                diff_lines = zapgen.diff(old, proposed["yaml"], diff_label, f"proposal #{proposed['id']}")
        if not problem and request.args.get("prompt") == "plan":
            try:
                prompt = zap_ai.plan_prompt(zapgen.build_draft(cfg, db, store, t))
            except _ERRORS as e:
                prompt_error = str(e)
        rep = zap_report.latest_report(db, t)
        alerts = zap_report.alerts(db, rep["id"]) if rep else []
        if "hide_form" in request.args:                     # the filter form was sent: remember it
            session["zap_hide"] = [h for h in request.args.getlist("hide") if h in zap_report.HIDE]
        hide = set(session.get("zap_hide", []))
        shown = zap_report.visible(alerts, hide)
        groups = zap_report.groups(shown)
        rule_text = zap_report.rules(db, rep["id"]) if rep else {}
        alerts_prompt = ""
        if rep and request.args.get("prompt") == "alerts":
            alerts_prompt = zap_ai.alerts_prompt(db, t)
        run_kind = zap_run.credential_kind(approved) if approved else ""
        cap_info, cap_error = None, ""
        if run_kind == "session":
            try:
                cap_info = zap_run.capture_session(cfg, db, t, approved)[1]   # the value itself never reaches the page
            except zap_run.ZapRunError as e:
                cap_error = str(e)
        run_job = zap_run.active(db, t)
        running = bool(run_job and run_job["status"] in rmod.ACTIVE)
        run_item = rmod.job_items(db, run_job["id"])[0] if run_job else None
        redo, not_yet = _probes_again(t) if rep and not running else ([], [])
        return render_template(
            "scanner_zap.html", tab="scanners", problem=problem, proposed=proposed, approved=approved,
            run_job=run_job, run_item=run_item, running=running, redo=redo, not_yet=not_yet,
            est={e.id: rmod.est_seconds(e) for e in redo},
            run_log=zap_run.log_tail(cfg, t, run_job["id"]) if run_job else "",
            run_checks=[] if (problem or running) else zap_run.preconditions(cfg, db, t),
            run_kind=run_kind, capture_session=cap_info, capture_session_error=cap_error,
            campaign=zap_parts.latest_campaign(db, t), part_size=cfg.zap_part_size,
            session_every=cfg.zap_session_every,
            other_job=None if running else rmod.active_job(db, t),
            zap_image=cfg.zap_image, zap_timeout=cfg.zap_timeout, zap_memory=cfg.zap_memory,
            diff_lines=diff_lines, diff_label=diff_label, prompt=prompt, prompt_error=prompt_error,
            plan_answer=zap_ai.load_plan_answer(cfg, t), report=rep, alerts=alerts, groups=groups,
            rule_text=rule_text, hide=hide, hide_choices=zap_report.HIDE, shown=len(shown),
            alerts_prompt=alerts_prompt, filters=zap_report.filters(db, t),
            tag=tagmod.selected_name(db, t), verdicts=zap_report.VERDICTS,
            suggested=zap_report.suggested_regex, review_days=zap_report.FILTER_REVIEW_DAYS,
            template=zapgen.template_path(cfg))

    @app.post("/t/<name>/scanners/zap/generate")
    @admin_required
    def scanner_zap_generate(name: str):
        t = load_target(name)
        try:
            row = zapgen.generate(cfg, db, store, t, g.user["username"], auth_mode=request.form.get("auth", "auto"))
            flash(f"Proposal #{row['id']} generated. Read the diff, then approve it.")
        except _ERRORS as e:
            flash(f"Not generated: {e}")
        return back(t, "plan")

    @app.post("/t/<name>/scanners/zap/approve")
    @admin_required
    def scanner_zap_approve(name: str):
        t = load_target(name)
        try:
            zapgen.approve(db, t, int(request.form.get("config", "0") or 0), request.form.get("sha256", ""),
                           g.user["username"])
            flash("Plan approved; it can be downloaded now.")
        except (zapgen.ZapError, ValueError) as e:
            flash(f"Not approved: {e}")
        return back(t, "plan")

    @app.get("/t/<name>/scanners/zap/approved.yaml")
    @login_required
    def scanner_zap_download(name: str):
        t = load_target(name)
        try:
            text, row = zapgen.approved_yaml(db, t)
        except zapgen.ZapError as e:
            flash(str(e))
            return back(t, "plan")
        tag = tagmod.selected_name(db, t)
        fname = f"zap-{t.name}{'-' + tag if tag else ''}-{row['id']}.yaml"
        return Response(text, mimetype="application/x-yaml",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})

    @app.post("/t/<name>/scanners/zap/ai-plan")
    @admin_required
    def scanner_zap_ai_plan(name: str):
        t = load_target(name)
        try:
            if request.form.get("clear") == "1":
                zap_ai.clear_plan_answer(cfg, t)
                flash("AI answer removed; generate again to drop its changes.")
            else:
                ans = zap_ai.save_plan_answer(cfg, db, store, t, request.form.get("answer", ""), g.user["username"])
                flash(f"AI answer saved ({len(ans['exclude_urls'])} URL(s), {len(ans['technology'])} technology "
                      f"decision(s), {len(ans['rejected'])} rejected). Generate again to see what it changes.")
                for x in ans["rejected"][:10]:
                    flash(f"Rejected: {x}")
        except _ERRORS as e:
            flash(f"Not saved: {e}")
        return back(t, "ai")

    @app.post("/t/<name>/scanners/zap/report")
    @admin_required
    def scanner_zap_report(name: str):
        t = load_target(name)
        f = request.files.get("report")
        try:
            if not f or not f.filename:
                raise zap_report.ZapReportError("choose the report file")
            data = f.read(MAX_REPORT_BYTES + 1)
            if len(data) > MAX_REPORT_BYTES:
                raise zap_report.ZapReportError("the report is larger than 45 MB")
            rep = zap_report.import_report(db, store, cat, t, data, f.filename, g.user["username"])
            flash(f"Report imported: {rep['instances']} alert instance(s), zap-report version {rep['evidence_ver']}.")
            for w in rep["warnings"]:
                flash(f"Warning: {w}")
        except _ERRORS as e:
            flash(f"Not imported: {e}")
        return back(t, "report")

    @app.post("/t/<name>/scanners/zap/alert/<int:alert_id>")
    @admin_required
    def scanner_zap_alert(name: str, alert_id: int):
        t = load_target(name)
        try:
            zap_report.set_verdict(db, t, alert_id, request.form.get("verdict", ""), g.user["username"])
        except zap_report.ZapReportError as e:
            flash(str(e))
        return back(t, f"a{alert_id}")

    @app.post("/t/<name>/scanners/zap/alerts/verdict")
    @admin_required
    def scanner_zap_alerts_verdict(name: str):
        """One verdict for every alert of a group (one rule on one request)."""
        t = load_target(name)
        try:
            ids = [int(x) for x in request.form.getlist("alert")]
            n = zap_report.set_verdicts(db, t, ids, request.form.get("verdict", ""), g.user["username"])
            flash(f"Verdict set on {n} alert(s).")
        except (ValueError, zap_report.ZapReportError) as e:
            flash(str(e))
        return back(t, f"g{request.form.get('group', '')}")

    @app.post("/t/<name>/scanners/zap/ai-alerts")
    @admin_required
    def scanner_zap_ai_alerts(name: str):
        t = load_target(name)
        try:
            res = zap_ai.save_alert_answer(db, t, request.form.get("answer", ""), g.user["username"])
            flash(f"{res['drafted']} AI draft verdict(s) saved: a draft only, no verdict or filter was set.")
            for x in res["rejected"][:10]:
                flash(f"Rejected: {x}")
        except _ERRORS as e:
            flash(f"Not saved: {e}")
        return back(t, "report")

    @app.post("/t/<name>/scanners/zap/filter")
    @admin_required
    def scanner_zap_filter(name: str):
        t = load_target(name)
        fm = request.form
        try:
            aid = int(fm.get("alert", "0") or 0)
            zap_report.add_filter(db, t, rule_id=fm.get("rule_id", ""), url_regex=fm.get("url_regex", ""),
                                  param=fm.get("param", ""), reason=fm.get("reason", ""),
                                  review_by=fm.get("review_by", ""), actor=g.user["username"],
                                  alert_id=aid or None)
            flash("Filter added. It goes into the next generated plan, which needs approval again.")
        except (zap_report.ZapReportError, tmod.TargetError, ValueError) as e:
            flash(f"Not added: {e}")
        return back(t, "filters")

    @app.post("/t/<name>/scanners/zap/filter/<int:filter_id>")
    @admin_required
    def scanner_zap_filter_edit(name: str, filter_id: int):
        t = load_target(name)
        try:
            if request.form.get("action") == "disable":
                zap_report.disable_filter(db, t, filter_id, g.user["username"])
                flash("Filter disabled.")
            else:
                zap_report.extend_filter(db, t, filter_id, request.form.get("review_by", ""), g.user["username"])
                flash("Review date set.")
        except zap_report.ZapReportError as e:
            flash(str(e))
        return back(t, "filters")

    @app.post("/t/<name>/scanners/zap/run")
    @admin_required
    def scanner_zap_run(name: str):
        t = load_target(name)
        f = request.form
        try:
            job_id = zap_run.enqueue(cfg, db, cat, t, g.user["username"], agree=f.get("agree") == "1",
                                     user=f.get("zap_user", ""), password=f.get("zap_pass", ""),
                                     cookie=f.get("zap_cookie", ""),
                                     cookie_from_capture=f.get("cookie_source") == "capture",
                                     session_check=f.get("skip_session_check") != "1",
                                     parts=f.get("parts") == "1", restart=f.get("restart") == "1")
            flash(f"ZAP run queued as job {job_id}; the worker starts it. This page shows the log while it runs.")
        except _ERRORS as e:
            flash(f"Not started: {e}")
        return back(t, "run")

    @app.post("/t/<name>/scanners/zap/session-check")
    @admin_required
    def scanner_zap_session_check(name: str):
        """Check the session cookie alone (two GETs of one page, with and without it); no ZAP."""
        t = load_target(name)
        f = request.form
        try:
            res = zap_run.check_session_now(cfg, db, cat, t, g.user["username"], cookie=f.get("zap_cookie", ""),
                                            cookie_from_capture=f.get("cookie_source") == "capture")
            flash(f"Session ({res['source']}): {zap_session.summary(res)}")
        except _ERRORS as e:
            flash(f"Session not checked: {e}")
        return back(t, "run")

    @app.get("/t/<name>/scanners/zap/run/<int:job_id>/log")
    @login_required
    def scanner_zap_log(name: str, job_id: int):
        """The whole log of a ZAP job (credential values already masked when it was written);
        ?part=N: only the lines of that part's container."""
        t = load_target(name)
        if not db.one("SELECT 1 FROM jobs WHERE id = ? AND target_id = ? AND mode = 'zap'", (job_id, t.id)):
            abort(404)
        path = zap_run.log_path(cfg, t, job_id)
        if not path.is_file():
            return Response(f"Job {job_id} has no log: ZAP was not started for it.\n", 404,
                            mimetype="text/plain")
        text = path.read_text(encoding="utf-8", errors="replace")
        part = request.args.get("part", type=int)
        if part:
            text = zap_run.log_section(text, part) or f"No section for part {part} in the log of job {job_id}.\n"
        return Response(text, mimetype="text/plain")

    @app.post("/t/<name>/scanners/zap/run/<int:job_id>/stop")
    @admin_required
    def scanner_zap_stop(name: str, job_id: int):
        t = load_target(name)
        if not db.one("SELECT 1 FROM jobs WHERE id = ? AND target_id = ? AND mode = 'zap'", (job_id, t.id)):
            abort(404)
        zap_run.cancel(db, job_id, g.user["username"])
        flash(f"Job {job_id}: stop requested; the container is stopped (docker stop) within a minute.")
        return back(t, "run")
