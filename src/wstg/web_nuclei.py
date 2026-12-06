"""Scanners tab > Nuclei: generate the plan, approve it, run it, read the hits, decide them.

URLs under /t/<target>/scanners/nuclei. Every POST is admin-only (and CSRF-checked by the app);
the approved plan can be downloaded by any signed-in user.
"""
from __future__ import annotations

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import nuclei, nuclei_run, scanplan, zapgen
from . import runner as rmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config
from .web import admin_required, login_required

MAX_RESULTS_BYTES = 45 * 1024 * 1024
_ERRORS = (nuclei.NucleiError, nuclei_run.NucleiRunError, scanplan.PlanError, evmod.EvidenceError, tmod.TargetError)


def register(app: Flask, cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store) -> None:

    def load_target(name: str) -> tmod.Target:
        t = tmod.get(db, name)
        if not t:
            abort(404)
        g.target = t
        session["target"] = t.name
        return t

    def back(t: tmod.Target, anchor: str = ""):
        return redirect(url_for("scanner_nuclei", name=t.name) + (f"#{anchor}" if anchor else ""))

    @app.get("/t/<name>/scanners/nuclei")
    @login_required
    def scanner_nuclei(name: str):
        t = load_target(name)
        problem = ""
        if t.type != "fqdn":
            problem = "a Nuclei plan needs an FQDN target"
        else:
            try:
                probs = tmod.scope_problems(tmod.get_scope(db, t))
                if probs:
                    problem = "the scope record does not allow it yet: " + "; ".join(probs)
            except tmod.TargetError as e:
                problem = str(e)
        if not problem and not nuclei.template_path(cfg).is_file():
            problem = f"Nuclei template not found: {nuclei.template_path(cfg)} (set WSTG_NUCLEI_TEMPLATE)"
        templates_problem = nuclei.templates_problem(cfg)
        proposed = scanplan.current(db, t, nuclei.SCANNER, "proposed")
        approved = scanplan.current(db, t, nuclei.SCANNER, "approved")
        diff_lines, diff_label = [], ""
        if proposed:
            old, diff_label = scanplan.baseline(db, t, nuclei.SCANNER)
            if diff_label:
                diff_lines = zapgen.diff(old, proposed["text"], diff_label, f"proposal #{proposed['id']}")
        rep = nuclei.latest_report(db, t)
        run_job = nuclei_run.active(db, t)
        running = bool(run_job and run_job["status"] in rmod.ACTIVE)
        return render_template(
            "scanner_nuclei.html", tab="scanners", problem=problem, templates_problem=templates_problem,
            proposed=proposed, approved=approved, diff_lines=diff_lines, diff_label=diff_label,
            run_job=run_job, run_item=rmod.job_items(db, run_job["id"])[0] if run_job else None, running=running,
            run_log=nuclei_run.log_tail(cfg, t, run_job["id"]) if run_job else "",
            run_checks=[] if (problem or running) else nuclei_run.preconditions(cfg, db, t),
            other_job=None if running else rmod.active_job(db, t),
            report=rep, hits=nuclei.hits(db, rep["id"]) if rep else [], verdicts=nuclei.VERDICTS,
            severities=nuclei.SEVERITIES, default_severities=nuclei.DEFAULT_SEVERITIES,
            default_rate=nuclei.DEFAULT_RATE, max_rate=nuclei.MAX_RATE,
            image=cfg.nuclei_image, timeout=cfg.nuclei_timeout, memory=cfg.nuclei_memory,
            templates_dir=cfg.nuclei_templates_dir(), template=nuclei.template_path(cfg),
            tag=tagmod.selected_name(db, t))

    @app.post("/t/<name>/scanners/nuclei/generate")
    @admin_required
    def scanner_nuclei_generate(name: str):
        t = load_target(name)
        try:
            row = nuclei.generate(cfg, db, t, g.user["username"], severities=request.form.getlist("severity"),
                                  rate_limit=int(request.form.get("rate_limit") or nuclei.DEFAULT_RATE))
            flash(f"Proposal #{row['id']} generated. Read it, then approve it.")
        except (*_ERRORS, ValueError) as e:
            flash(f"Not generated: {e}")
        return back(t, "plan")

    @app.post("/t/<name>/scanners/nuclei/approve")
    @admin_required
    def scanner_nuclei_approve(name: str):
        t = load_target(name)
        try:
            scanplan.approve(db, t, nuclei.SCANNER, int(request.form.get("plan", "0") or 0),
                             request.form.get("sha256", ""), g.user["username"])
            flash("Plan approved; it can be run now.")
        except (scanplan.PlanError, ValueError) as e:
            flash(f"Not approved: {e}")
        return back(t, "plan")

    @app.get("/t/<name>/scanners/nuclei/approved.yaml")
    @login_required
    def scanner_nuclei_download(name: str):
        t = load_target(name)
        try:
            row = nuclei.approved(db, t)
        except nuclei.NucleiError as e:
            flash(str(e))
            return back(t, "plan")
        tag = tagmod.selected_name(db, t)
        fname = f"nuclei-{t.name}{'-' + tag if tag else ''}-{row['id']}.yaml"
        return Response(row["text"], mimetype="application/x-yaml",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"'})

    @app.post("/t/<name>/scanners/nuclei/run")
    @admin_required
    def scanner_nuclei_run(name: str):
        t = load_target(name)
        try:
            job_id = nuclei_run.enqueue(cfg, db, cat, t, g.user["username"], agree=request.form.get("agree") == "1")
            flash(f"Nuclei run queued as job {job_id}; the worker starts it. This page shows the log while it runs.")
        except _ERRORS as e:
            flash(f"Not started: {e}")
        return back(t, "run")

    @app.post("/t/<name>/scanners/nuclei/run/<int:job_id>/stop")
    @admin_required
    def scanner_nuclei_stop(name: str, job_id: int):
        t = load_target(name)
        if not db.one("SELECT 1 FROM jobs WHERE id = ? AND target_id = ? AND mode = 'nuclei'", (job_id, t.id)):
            abort(404)
        nuclei_run.cancel(db, job_id, g.user["username"])
        flash(f"Job {job_id}: stop requested; the container is stopped (docker stop) within a minute.")
        return back(t, "run")

    @app.post("/t/<name>/scanners/nuclei/import")
    @admin_required
    def scanner_nuclei_import(name: str):
        t = load_target(name)
        f = request.files.get("results")
        try:
            if not f or not f.filename:
                raise nuclei.NucleiError("choose the JSONL file")
            data = f.read(MAX_RESULTS_BYTES + 1)
            if len(data) > MAX_RESULTS_BYTES:
                raise nuclei.NucleiError("the file is larger than 45 MB")
            rep = nuclei.import_report(db, store, cat, t, data, f.filename, g.user["username"])
            flash(f"Results imported: {rep['hits']} hit(s), nuclei-report version {rep['evidence_ver']}.")
            for w in rep["warnings"]:
                flash(f"Warning: {w}")
        except _ERRORS as e:
            flash(f"Not imported: {e}")
        return back(t, "results")

    @app.post("/t/<name>/scanners/nuclei/hit/<int:hit_id>")
    @admin_required
    def scanner_nuclei_hit(name: str, hit_id: int):
        t = load_target(name)
        try:
            nuclei.set_verdict(db, t, hit_id, request.form.get("verdict", ""), g.user["username"])
        except nuclei.NucleiError as e:
            flash(str(e))
        return back(t, f"h{hit_id}")
