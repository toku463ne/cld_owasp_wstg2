"""Target pages: target selector, the four main tabs, settings (scope), WSTG pages.

URLs: /t/<target>/ (WSTG index), /t/<target>/findings, /t/<target>/manual,
/t/<target>/auto, /t/<target>/settings, /t/<target>/wstg/<test id>.
"""

from __future__ import annotations

import io
import json
import re

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from markupsafe import Markup, escape

from . import catalog as catmod
from . import compare as cmpmod
from . import db as dbmod
from . import evidence as evmod
from . import findings as fmod
from . import ai_files, ai_review
from . import bundle_run
from . import nuclei, zap_report
from . import runner as rmod
from . import provenance
from . import tags as tagmod
from . import targets as tmod
from . import users
from .config import Config
from .web import _local_path, admin_required, login_required

_TICKS_RE = re.compile(r"`([^`]+)`")
# Spaces that sit right before an inline numbered sub-step ("1. ", "2. " ...).
_NUM_STEP_RE = re.compile(r"(?<=\S) +(?=\d{1,2}\. +[A-Za-z`])")


def ticks(text: str) -> Markup:
    """Escape text and show `code` spans as <code>."""
    return Markup(_TICKS_RE.sub(lambda m: f"<code>{m.group(1)}</code>", str(escape(text or ""))))


def cmdtext(command: str) -> Markup:
    """Show a shell command across lines: break after each top-level `;` (a
    statement separator), leaving `;` inside quotes untouched. A newline is a
    statement separator in bash too, so the command still runs if copied."""
    out, quote = [], None
    for ch in command or "":
        out.append(ch)
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == ";":
            out.append("\n")
    text = re.sub(r";[ \t]*\n[ \t]*", ";\n", "".join(out))
    text = re.sub(r"\n{2,}", "\n", text).strip()
    return Markup(str(escape(text)))


def optext(text: str) -> Markup:
    """Render a step operation: like `ticks`, but also put each embedded command
    (a `code` span with a space) and each inline numbered sub-step on its own
    line, so a long operation is not one wall of text. The line breaks are shown
    by the `.operation` pre-wrap style; the source data is unchanged."""
    esc = _NUM_STEP_RE.sub("\n", str(escape(text or "")))

    def code(m: re.Match) -> str:
        inner = m.group(1)
        return f"\n<code>{inner}</code>\n" if " " in inner else f"<code>{inner}</code>"

    out = re.sub(r"\n{2,}", "\n", _TICKS_RE.sub(code, esc)).strip("\n")
    return Markup(out)


_SENTENCE_RE = re.compile(r"(?<=[.])[ \t]+(?=[A-Z\"])")


def desctext(text: str) -> Markup:
    """Render an evidence description readably: each sentence on its own line, and a
    command (a `code` span with a space) on its own line too, so a long description is
    not one wall of text. The source data is unchanged."""
    out = []
    for i, part in enumerate(re.split(r"(`[^`]+`)", text or "")):
        if i % 2:                               # a `code` span
            inner = part[1:-1]
            out.append(f"\n<code>{escape(inner)}</code>\n" if " " in inner else f"<code>{escape(inner)}</code>")
        else:
            out.append(_SENTENCE_RE.sub("\n", str(escape(part))))
    s = re.sub(r"\n[ \t]*[,;:][ \t]*", "\n", "".join(out))   # drop a comma/colon left at a line start
    s = re.sub(r"\n{2,}", "\n", s).strip("\n")
    return Markup(s.replace("\n", "<br>"))


_STATUS_CLASS = {"-": "none", "": "none", "no need": "noneed"}


def status_class(status: str) -> str:
    """CSS class suffix for a status (the display string may contain a space)."""
    return _STATUS_CLASS.get(status, status)


def register(app: Flask, cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store) -> None:
    app.jinja_env.filters["ticks"] = ticks
    app.jinja_env.filters["optext"] = optext
    app.jinja_env.filters["desctext"] = desctext
    app.jinja_env.filters["cmdtext"] = cmdtext
    app.jinja_env.filters["statusclass"] = status_class

    def load_target(name: str) -> tmod.Target:
        t = tmod.get(db, name)
        if not t:
            abort(404)
        g.target = t
        session["target"] = t.name
        return t

    def tests_for(t: tmod.Target) -> list[catmod.Test]:
        return [x for x in cat.tests.values() if t.type in x.target_types]

    def placeholder_values(t: tmod.Target) -> dict[str, str]:
        """Placeholder values ({fqdn}, {domain}, {base_url}) for rendering a description;
        falls back to the target name when there is no usable scope record."""
        try:
            return tmod.placeholder_values(cfg, t, tmod.get_scope(db, t))
        except tmod.TargetError:
            values = {"domain": t.domain or "{domain}"}
            if t.type == "fqdn":
                values.update(fqdn=t.name, base_url=f"https://{t.name}", port="443")
            return values

    def collected(t: tmod.Target) -> dict[str, dict]:
        return ai_files.collected(db, cat, store, t)

    @app.context_processor
    def inject_targets():
        if g.get("user") is None:
            return {}
        t = g.get("target")
        return {"all_targets": tmod.list_all(db), "target": t,
                "target_tags": tagmod.list_all(db, t) if t else [],
                "selected_tag": tagmod.selected_name(db, t) if t else ""}

    @app.get("/")
    @login_required
    def index():
        last = session.get("target")
        if last and tmod.get(db, last):
            return redirect(url_for("wstg_index", name=last))
        all_t = tmod.list_all(db)
        if all_t:
            return redirect(url_for("wstg_index", name=all_t[0].name))
        return render_template("index.html")

    # ---- targets ----------------------------------------------------------

    @app.route("/targets/new", methods=["GET", "POST"])
    @admin_required
    def target_new():
        domains = [t for t in tmod.list_all(db) if t.type == "domain"]
        form = request.form if request.method == "POST" else {
            "type": request.args.get("type", "fqdn"), "parent": request.args.get("parent", "")}
        if request.method == "POST":
            try:
                t = tmod.create(db, cfg, form.get("name", ""), form.get("type", ""),
                                parent=form.get("parent") or None, description=form.get("description", ""),
                                actor=g.user["username"])
                session["target"] = t.name
                flash(f"Target {t.name} created. Set its scope record before running commands.")
                return redirect(url_for("target_settings", name=t.name))
            except tmod.TargetError as e:
                flash(str(e))
        return render_template("target_new.html", domains=domains, form=form)

    @app.get("/t/<name>/compare")
    @login_required
    def compare_tab(name: str):
        """Two conditions side by side. The reference is this target under tag `a`; the other
        side is `b_target` (default this target) under tag `b`. A tag of '' means no tag (the
        newest version of all - evidence collected before tags, or on a never-tagged host).
        `format=md|json` downloads the comparison as a file."""
        t = load_target(name)
        names = [g["name"] for g in tagmod.list_all(db, t)]
        sel = tagmod.selected_name(db, t)
        # Same-type targets, to compare two host names pointing at the same web server.
        others = [x for x in tmod.list_all(db) if x.type == t.type and x.id != t.id]
        a = request.args.get("a", "")
        b_name = request.args.get("b_target", "") or t.name
        bt = tmod.get(db, b_name) if b_name != t.name else t
        b = request.args.get("b", "")
        names_b = [g["name"] for g in tagmod.list_all(db, bt)] if bt else []
        if not request.args and len(names) >= 2:
            # default: the selected tag against the first other one (the older tag is the reference)
            b = sel if sel and sel != names[0] else names[1]
            a = next(n for n in names if n != b)
        data, error = None, ""
        if request.args or (a and b):
            if not bt:
                error = f"no such target: {b_name}"
            else:
                try:
                    data = cmpmod.build(cfg, db, cat, store, t, a, b, b_target=bt)
                except cmpmod.CompareError as e:
                    error = str(e)
        fmt = request.args.get("format", "")
        if data and fmt in ("md", "json"):
            body = cmpmod.to_markdown(data) if fmt == "md" else json.dumps(data, indent=2, ensure_ascii=False) + "\n"
            tag = lambda s: (s.split("/", 1)[-1].replace(" ", "") or "notag")   # noqa: E731
            return send_file(io.BytesIO(body.encode()), as_attachment=True,
                             download_name=f"compare-{t.name}-{tag(data['a'])}-{data['target_b']}-{tag(data['b'])}.{fmt}",
                             mimetype="text/markdown" if fmt == "md" else "application/json")
        return render_template("compare.html", tab="compare", names=names, names_b=names_b, others=others,
                               a=a, b=b, b_target=b_name, d=data, error=error)

    @app.get("/t/<name>/tags")
    @login_required
    def tags_page(name: str):
        t = load_target(name)
        return render_template("tags.html", tab="tags", scope=tmod.get_scope(db, t))

    @app.post("/t/<name>/tags")
    @admin_required
    def tag_create(name: str):
        t = load_target(name)
        actor = g.user["username"]
        try:
            tag = tagmod.create(db, t, request.form.get("tag", ""), actor, request.form.get("note", ""))
            msg = f"Tag {tag['name']} created."
            if request.form.get("latest"):
                n = store.tag_latest(t, tag["name"], actor)
                msg += f" {n} current latest version(s) tagged."
            if request.form.get("select"):
                store.select_tag(t, tag["name"], actor)
                msg += " It is now the selected tag."
            flash(msg)
        except tagmod.TagError as e:
            flash(str(e))
        return redirect(url_for("tags_page", name=t.name))

    @app.post("/t/<name>/tags/select")
    @admin_required
    def tag_select(name: str):
        t = load_target(name)
        try:
            tag = store.select_tag(t, request.form.get("tag", ""), g.user["username"])
            flash(f"Selected tag: {tag['name']}. New evidence gets this tag; evidence without it counts as "
                  "not collected." if tag else "No tag selected: the newest version of every evidence is used.")
        except tagmod.TagError as e:
            flash(str(e))
        return redirect(_local_path(request.form.get("next")) if request.form.get("next")
                        else url_for("wstg_index", name=t.name))

    @app.post("/t/<name>/tags/<tag>/conditions")
    @admin_required
    def tag_conditions(name: str, tag: str):
        t = load_target(name)
        try:
            tagmod.set_conditions(db, t, tag, request.form.get("conditions", ""), g.user["username"])
            flash(f"Run conditions of {tag} saved.")
        except tagmod.TagError as e:
            flash(str(e))
        return redirect(url_for("tags_page", name=t.name))

    @app.post("/t/<name>/tags/<tag>/origin")
    @admin_required
    def tag_origin(name: str, tag: str):
        t = load_target(name)
        scope = tmod.get_scope(db, t)
        try:
            stored = tagmod.set_origin(db, t, tag, request.form.get("origin", ""),
                                       set(scope.origin_ips), g.user["username"])
            flash(f"Origin of {tag} set to {stored} (host name and TLS SNI stay {t.name})." if stored
                  else f"Origin of {tag} cleared (normal DNS).")
        except tagmod.TagError as e:
            flash(str(e))
        return redirect(url_for("tags_page", name=t.name))

    @app.post("/t/<name>/tags/<tag>/latest")
    @admin_required
    def tag_latest(name: str, tag: str):
        t = load_target(name)
        try:
            n = store.tag_latest(t, tag, g.user["username"])
            flash(f"{n} current latest version(s) tagged {tag}.")
        except tagmod.TagError as e:
            flash(str(e))
        return redirect(url_for("tags_page", name=t.name))

    @app.route("/t/<name>/settings", methods=["GET", "POST"])
    @login_required
    def target_settings(name: str):
        t = load_target(name)
        if request.method == "POST":
            if not users.can_write(g.user):
                abort(403)
            try:
                tmod.update_description(db, t, request.form.get("description", ""), g.user["username"])
                tmod.update_scope(
                    db, t, allowed_hosts=request.form.get("allowed_hosts", ""),
                    allowed_ports=request.form.get("allowed_ports", ""),
                    base_url=request.form.get("base_url", ""),
                    authorization_ref=request.form.get("authorization_ref", ""),
                    valid_from=request.form.get("valid_from", ""),
                    valid_until=request.form.get("valid_until", ""),
                    origin_ips=request.form.get("origin_ips", ""), actor=g.user["username"])
                flash("Saved.")
                return redirect(url_for("target_settings", name=t.name))
            except tmod.TargetError as e:
                flash(str(e))
            t = load_target(name)
        scope = tmod.get_scope(db, t)
        return render_template("target_settings.html", tab="settings", scope=scope,
                               problems=tmod.scope_problems(scope),
                               evidence_dir=tmod.evidence_dir(cfg, t))

    # ---- main tabs --------------------------------------------------------

    @app.get("/t/<name>/")
    @login_required
    def wstg_index(name: str):
        t = load_target(name)
        vs = tmod.verdicts(db, t)
        have = collected(t)
        reviews = tmod.test_reviews(db, t)
        rows = []
        prompts_dir = ai_files.folder(cfg, t) / "prompts"
        for test in tests_for(t):
            sc = cat.scenarios.get(test.id)
            has_ev = any(e.id in have for e in cat.evidence_for(test.id))
            if test.merged_into:
                st = None
            else:
                st = reviews.get(test.id, {}).get("override") \
                    or tmod.status(len(sc.steps) if sc else 0, vs.get(test.id, {}), has_ev)
            rows.append({"test": test, "scenario": sc, "status": st,
                         "evidence": ai_files.evidence_state(cat, test.id, have) if sc else None,
                         "recon": ai_files.recon_state(cat, test.id, have) if sc else None,
                         "owner": ai_files.owner_state(cat, test.id, have) if sc else None,
                         "prompt": sc is not None and (prompts_dir / f"{test.id}.md").exists()})
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in tmod.STATUSES}
        ev_counts = {s: sum(1 for r in rows if r["evidence"] and r["evidence"]["state"] == s)
                     for s in ("complete", "partial", "none")}
        # Recon done = every test whose automatic recon evidence is all collected (or needs none).
        recon_rows = [r for r in rows if r["recon"] and r["recon"]["state"] != "no evidence"]
        recon_counts = {"done": sum(1 for r in recon_rows if r["recon"]["state"] == "complete"),
                        "pending": sum(1 for r in recon_rows if r["recon"]["state"] != "complete"),
                        "total": len(recon_rows)}
        questions = ai_files.owner_questions(cat, t.type, have)
        owner_counts = {"answered": sum(1 for q in questions if q["answered"]),
                        "open": sum(1 for q in questions if not q["answered"]), "total": len(questions)}
        scope_problems = tmod.scope_problems(tmod.get_scope(db, t))
        return render_template("wstg_index.html", tab="index", rows=rows, counts=counts, owner_counts=owner_counts,
                               scope_problems=scope_problems, ai_folder=ai_files.folder(cfg, t),
                               ev_counts=ev_counts, recon_counts=recon_counts,
                               ai_answers=len(ai_files.answer_files(cfg, t)),
                               ai_prompts=len(ai_files.tests_with_scenarios(cat, t)),
                               bundle=bundle_run.status(cfg, t), anon_extra=ai_files.extra_text(cfg, t),
                               zap=zap_report.by_test(db, t), nuclei=nuclei.by_test(db, t))

    @app.get("/t/<name>/owner-questions")
    @login_required
    def owner_questions(name: str):
        """Questions only the system owner or developers can answer, to send in one go."""
        t = load_target(name)
        values = placeholder_values(t)
        rows = ai_files.owner_questions(cat, t.type, collected(t))
        for r in rows:
            r["question"] = catmod.render(r["ev"].ask_owner, values)
            r["owner"] = tmod.evidence_owner(t, r["ev"].target_type)
        open_rows = [r for r in rows if not r["answered"]]
        text = "\n\n".join(f"{i}. {r['question']}\n   (for {', '.join(r['used_by']) or '-'}; evidence {r['ev'].id})"
                            for i, r in enumerate(open_rows, 1))
        return render_template("owner_questions.html", tab="index", rows=rows, open_rows=open_rows,
                               text=f"Questions about {t.name}\n\n{text}\n" if open_rows else "")

    @app.get("/t/<name>/manual")
    @login_required
    def manual_tab(name: str):
        t = load_target(name)
        have = collected(t)
        values = placeholder_values(t)
        rows = []
        for e in cat.evidence.values():
            owner = tmod.evidence_owner(t, e.target_type)
            if e.kind == "manual" and owner:
                rows.append({"ev": e, "owner": owner, "row": have.get(e.id), "used_by": cat.tests_using(e.id),
                             "desc": catmod.render(e.description, values)})
        rows.sort(key=lambda r: (r["owner"] != t.name, r["used_by"][:1], r["ev"].id))
        old = {o["evidence"]: o["outdated"] for o in provenance.outdated_results(store, cat, t)}
        return render_template("manual_tab.html", tab="manual", rows=rows, old_results=old)

    @app.get("/t/<name>/auto")
    @login_required
    def auto_tab(name: str):
        t = load_target(name)
        have = {k: v for k, v in collected(t).items() if v["owner"] == t.name}
        failed = store.failed_rows(t)
        evs = [e for e in cat.evidence.values()
               if e.kind == "auto" and e.target_type == t.type and not e.after_capture
               and not e.mutating and e.level != "active"]
        after = [{"ev": e, "capture": catmod.CAPTURE_KINDS[e.after_capture][0],
                  "role": catmod.CAPTURE_KINDS[e.after_capture][1], "status": rmod.capture_status(cfg, t, e)}
                 for e in cat.evidence.values()
                 if e.kind == "auto" and e.target_type == t.type and e.after_capture]
        active_probes = [e for e in cat.evidence.values()
                         if e.kind == "auto" and e.target_type == t.type and e.level == "active"]
        # Auto evidence that may change the target but is not one of the Active probes
        # (collected individually with the owner's agreement).
        mutating = [e for e in cat.evidence.values()
                    if e.kind == "auto" and e.target_type == t.type and e.mutating and e.level != "active"]
        job = rmod.last_job(db, t)
        items = rmod.job_items(db, job["id"]) if job else []
        active = bool(job and job["status"] in rmod.ACTIVE)
        waiting = bool(job and job["status"] == "queued")
        # Collected evidence that read an older version of one of its inputs.
        outdated = {e.id: rmod.stale_inputs(store, cat, t, e) for e in cat.evidence.values()
                    if e.kind == "auto" and e.target_type == t.type and e.inputs and e.id in have}
        outdated = {k: v for k, v in outdated.items() if v}
        # What "Collect stale again" collects without agreement (recon stale), and the fuller set
        # when the owner's test window is agreed (active / mutating stale probes join in, e.g. a
        # stale dom-xss-tests). redo_extra is just the agreement-only part, offered via a checkbox.
        redo = rmod.stale_plan(cat, store, cfg, t, "full")[0] if outdated else []
        redo_agreed, redo_notes = rmod.stale_plan(cat, store, cfg, t, "full", agreed=True) if outdated else ([], [])
        redo_ids = {e.id for e in redo}
        redo_extra = [e for e in redo_agreed if e.id not in redo_ids]
        old_results = provenance.outdated_results(store, cat, t)
        other_tags = [g["name"] for g in tagmod.list_all(db, t) if g["name"] != tagmod.selected_name(db, t)]
        return render_template("auto_tab.html", tab="auto", evidence=evs, after=after, mutating=mutating,
                               other_tags=other_tags,
                               active_probes=active_probes,
                               cat=cat, have=have, failed=failed, outdated=outdated,
                               redo=redo, redo_extra=redo_extra, redo_notes=redo_notes, old_results=old_results,
                               job=job, items=items, active=active, waiting=waiting,
                               stale=bool(job and rmod.stale(db, cfg, job)),
                               light_count=len(rmod.plan(cat, t, "light")), full_count=len(rmod.plan(cat, t, "full")),
                               active_count=len(rmod.plan(cat, t, "active")),
                               scope_problems=tmod.scope_problems(tmod.get_scope(db, t)))

    @app.post("/t/<name>/auto/collect")
    @admin_required
    def auto_collect(name: str):
        t = load_target(name)
        mode = request.form.get("mode", "light")
        # The Active probes run needs the owner's agreement (the test-window checkbox).
        agreed = bool(request.form.get("agree"))
        # Re-collect: collect again even what is already complete (e.g. to re-run a whole tier
        # with an updated probe), instead of skipping it.
        recollect = bool(request.form.get("recollect"))
        # Active probes only: read the recon evidence of another tag (the "known attack surface" run).
        inputs_from = request.form.get("inputs_from", "").strip() if mode == "active" else ""
        if mode == "active" and not agreed:
            flash("Active probes send active payloads: tick the owner-agreement box before collecting them.")
            return redirect(url_for("auto_tab", name=t.name))
        try:
            job = rmod.enqueue(db, cat, t, mode, g.user["username"], agreed=agreed, force=recollect,
                               inputs_from=inputs_from)
            flash(f"Job {job} queued. " + ("Everything is collected again; earlier versions are kept."
                                           if recollect else "Evidence that is already collected is skipped."))
        except rmod.RunError as e:
            flash(str(e))
        return redirect(url_for("auto_tab", name=t.name))

    @app.post("/t/<name>/auto/collect-stale")
    @admin_required
    def auto_collect_stale(name: str):
        t = load_target(name)
        from_ids = tuple(i for i in request.form.getlist("from") if i)
        # The owner-agreement box lets a stale active / mutating probe (e.g. dom-xss-tests) join
        # the stale run; without it those stay left out (collect them one at a time instead).
        agreed = bool(request.form.get("agree"))
        try:
            job, evs, notes = rmod.enqueue_stale(db, cat, store, cfg, t, request.form.get("mode", "full"),
                                                 g.user["username"], from_ids=from_ids, agreed=agreed)
            flash(f"Job {job} queued: collect again {', '.join(e.id for e in evs)} (earlier versions are kept)."
                  + (" Left out: " + "; ".join(notes) + "." if notes else ""))
        except rmod.RunError as e:
            flash(str(e))
        return redirect(url_for("auto_tab", name=t.name))

    @app.post("/t/<name>/auto/collect/<eid>")
    @admin_required
    def auto_collect_one(name: str, eid: str):
        t = load_target(name)
        force = bool(request.form.get("force"))
        agreed = bool(request.form.get("agree"))
        try:
            job = rmod.enqueue(db, cat, t, "light", g.user["username"], evidence_id=eid, force=force,
                               agreed=agreed, cfg=cfg)
            flash(f"Job {job} queued: {eid}" + (" (collect again; earlier versions are kept)." if force else "."))
        except rmod.RunError as e:
            flash(str(e))
        back = request.form.get("back")
        if back == "evidence":
            return redirect(url_for("evidence_page", name=t.name, eid=eid))
        return redirect(url_for("auto_tab", name=t.name))

    @app.post("/t/<name>/auto/jobs/<int:job_id>/cancel")
    @admin_required
    def auto_cancel(name: str, job_id: int):
        t = load_target(name)
        if not db.one("SELECT 1 FROM jobs WHERE id = ? AND target_id = ?", (job_id, t.id)):
            abort(404)
        rmod.cancel(db, job_id, g.user["username"])
        flash(f"Job {job_id}: stop requested. The running command is killed within a few seconds.")
        return redirect(url_for("auto_tab", name=t.name))

    @app.post("/t/<name>/auto/jobs/<int:job_id>/items/<int:seq>/stop")
    @admin_required
    def auto_stop_item(name: str, job_id: int, seq: int):
        t = load_target(name)
        if not db.one("SELECT 1 FROM jobs WHERE id = ? AND target_id = ?", (job_id, t.id)):
            abort(404)
        if rmod.stop_item(db, job_id, seq, g.user["username"]):
            flash(f"Job {job_id}: stopping item {seq}; the job goes on with the next item.")
        else:
            flash(f"Job {job_id}: item {seq} is not running.")
        return redirect(url_for("auto_tab", name=t.name))

    # ---- WSTG page --------------------------------------------------------

    @app.get("/t/<name>/wstg/<test_id>")
    @login_required
    def wstg_page(name: str, test_id: str):
        t = load_target(name)
        test = cat.tests.get(test_id)
        if not test:
            abort(404)
        if test.merged_into:
            flash(f"{test.id} is merged into {test.merged_into} in WSTG v4.2.")
            return redirect(url_for("wstg_page", name=t.name, test_id=test.merged_into))
        sc = cat.scenarios.get(test_id)
        have = collected(t)
        vs = tmod.verdicts(db, t, test_id).get(test_id, {})
        steps = ai_files.steps_for(cfg, db, cat, store, t, test_id, have)
        has_ev = any(e.id in have for e in cat.evidence_for(test_id))
        review = tmod.test_review(db, t, test_id)
        computed = tmod.status(len(steps), vs, has_ev) if sc else "-"
        st_value = review["override"] or computed
        findings = fmod.list_for(db, t, test_id)
        ai_prompt = ai_files.build_prompt(cfg, db, cat, store, t, test_id, steps) if sc else ""
        setters = ai_review.setters(db, t, test_id)
        owners: dict[str, tmod.Target | None] = {}
        for s in steps:
            s["by_ai"] = setters.get(s["n"], "").startswith(ai_review.AI_PREFIX)
            # Evidence made from an input that has a newer version since (e.g. crt.sh collected
            # again after a failure): its result is out of date - say so, with a button.
            s["stale"] = []
            for e in s["evidence"]:
                ev, owner = e["ev"], e["owner"]
                if ev.kind != "auto" or not ev.inputs or not owner:
                    continue
                if owner not in owners:
                    owners[owner] = t if owner == t.name else tmod.get(db, owner)
                ot = owners[owner]
                why = rmod.stale_inputs(store, cat, ot, ev) if ot else []
                if why:
                    cur = store.load(owner, ev.id)
                    s["stale"].append({"id": ev.id, "owner": owner, "version": cur.version if cur else None,
                                       "inputs": why})
            if s["step"].collects:
                s["collect_item"] = rmod.latest_item(db, t, s["step"].collects)
        zap_rep = zap_report.latest_report(db, t)
        zap_alerts = zap_report.alerts(db, zap_rep["id"], test_id) if zap_rep else []
        for s in steps:      # the ZAP alerts the map puts at a step: shown with its evidence
            s["zap"] = zap_report.groups([a for a in zap_report.for_step(zap_alerts, test_id, s["n"])
                                          if a["verdict"] != "false-positive"])
        nuclei_rep = nuclei.latest_report(db, t)
        nuclei_hits = nuclei.hits(db, nuclei_rep["id"], test_id) if nuclei_rep else []
        return render_template("wstg_page.html", tab="index", test=test, scenario=sc, steps=steps,
                               zap_report=zap_rep if zap_alerts else None, zap_alerts=zap_alerts,
                               nuclei_report=nuclei_rep if nuclei_hits else None, nuclei_hits=nuclei_hits,
                               status=st_value, computed=computed, status_options=tmod.STATUS_OVERRIDES,
                               step_verdict_options=("-", *tmod.VERDICTS),
                               applicable=t.type in test.target_types,
                               findings=findings, ai_prompt=ai_prompt, review=review,
                               ai=ai_review.latest(db, t, test_id) if sc else None)

    @app.post("/t/<name>/wstg/<test_id>/status")
    @admin_required
    def wstg_status(name: str, test_id: str):
        t = load_target(name)
        if test_id not in cat.tests or cat.tests[test_id].merged_into:
            abort(404)
        status = request.form.get("status", "")
        try:
            tmod.set_status_override(db, t, test_id, status, g.user["username"])
        except tmod.TargetError as e:
            flash(str(e))
        else:
            flash(f"{test_id}: status set to \"{status}\"." if status
                  else f"{test_id}: status back to automatic (computed from steps).")
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id))

    @app.post("/t/<name>/wstg/<test_id>/tester-review")
    @admin_required
    def wstg_tester_review(name: str, test_id: str):
        t = load_target(name)
        if test_id not in cat.tests or cat.tests[test_id].merged_into:
            abort(404)
        tmod.set_tester_review(db, t, test_id, request.form.get("review", ""), g.user["username"])
        flash(f"{test_id}: tester review saved.")
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id) + "#tester-review")

    @app.post("/t/<name>/wstg/<test_id>/ai-review")
    @admin_required
    def wstg_ai_import(name: str, test_id: str):
        t = load_target(name)
        sc = cat.scenarios.get(test_id)
        if not sc:
            abort(404)
        answer = request.form.get("answer", "")
        try:
            review = ai_review.parse(answer, test_id=test_id, target_name=t.name, step_count=len(sc.steps),
                                     kinds=sc.finding_kinds or tuple(cat.finding_kinds))
        except ai_review.ReviewError as e:
            flash(f"AI answer not imported: {e}")
            return redirect(url_for("wstg_page", name=t.name, test_id=test_id) + "#ai-review")
        out = ai_review.apply(db, store, cat, t, review, answer, g.user["username"],
                              overwrite=bool(request.form.get("overwrite")),
                              create_findings=bool(request.form.get("findings")))
        counts: dict[str, int] = {}
        for r in out["results"]:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        msg = "AI review imported: " + ", ".join(f"{v} {k}" for k, v in counts.items())
        if review.findings:
            msg += f"; {len(review.findings)} finding(s) proposed, {len(out['findings_created'])} created"
        flash(msg)
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id) + "#ai-review")

    @app.post("/t/<name>/wstg/<test_id>/ai-review/<int:review_id>/findings/<int:index>")
    @admin_required
    def wstg_ai_finding(name: str, test_id: str, review_id: int, index: int):
        t = load_target(name)
        if not db.one("SELECT 1 FROM ai_reviews WHERE id = ? AND target_id = ? AND test_id = ?",
                      (review_id, t.id, test_id)):
            abort(404)
        try:
            fid, new = ai_review.create_finding(db, t, review_id, index, g.user["username"])
        except (ai_review.ReviewError, fmod.FindingError) as e:
            flash(f"Finding not created: {e}")
            return redirect(url_for("wstg_page", name=t.name, test_id=test_id) + "#ai-review")
        flash("Finding created from the AI review; check and edit it." if new
              else "A finding with this title already exists.")
        return redirect(url_for("finding_page", name=t.name, fid=fid))

    @app.post("/t/<name>/wstg/<test_id>/ai-prompt/save")
    @admin_required
    def wstg_ai_prompt_save(name: str, test_id: str):
        t = load_target(name)
        if test_id not in ai_files.tests_with_scenarios(cat, t):
            abort(404)
        path = ai_files.save_prompts(cfg, db, cat, store, t, [test_id])["saved"][0]
        flash(f"AI prompt saved to {path}")
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id))

    @app.post("/t/<name>/ai/prompts")
    @admin_required
    def ai_prompts_save(name: str):
        t = load_target(name)
        evidence = request.form.get("evidence", "complete")
        existing = request.form.get("existing", "skip")
        if evidence not in ai_files.EVIDENCE_FILTERS or existing not in ai_files.EXISTING:
            abort(400)
        res = ai_files.save_prompts(cfg, db, cat, store, t, evidence=evidence, existing=existing)
        flash(f"AI prompts: {ai_files.summary(res)} in {ai_files.folder(cfg, t) / 'prompts'}")
        return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")

    @app.post("/t/<name>/ai/answers")
    @admin_required
    def ai_answers_import(name: str):
        t = load_target(name)
        results = ai_files.import_answers(cfg, db, cat, store, t, g.user["username"],
                                          overwrite=bool(request.form.get("overwrite")),
                                          create_findings=bool(request.form.get("findings")))
        if not results:
            flash(f"No answer files in {ai_files.folder(cfg, t) / 'answers'}")
        for r in results:
            flash(f"{r['file']}: {r['status']}" + (f" ({r['message']})" if r["message"] else ""))
        return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")

    @app.post("/t/<name>/ai/anonymized-zip")
    @admin_required
    def ai_anonymized_zip(name: str):
        t = load_target(name)
        extra = [x for x in request.form.get("extra", "").splitlines() if x.strip()]
        evidence = request.form.get("evidence", "complete")
        if evidence not in ai_files.EVIDENCE_FILTERS:
            abort(400)
        res = ai_files.anonymized_zip(cfg, db, cat, store, t, extra=extra, evidence=evidence)
        if not res["tests"]:
            flash("No AI prompts to anonymize yet; save the AI prompts first.")
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        return send_file(io.BytesIO(res["zip"]), mimetype="application/zip",
                         as_attachment=True, download_name=f"{t.name}-ai-anon.zip")

    @app.post("/t/<name>/ai/bundle-build")
    @admin_required
    def ai_bundle_build(name: str):
        t = load_target(name)
        evidence = request.form.get("evidence", "complete")
        if evidence not in ai_files.EVIDENCE_FILTERS:
            abort(400)
        scrub = bool(request.form.get("scrub"))
        anonymize = bool(request.form.get("anonymize"))
        batch = 0 if request.form.get("batch") == "0" else 5
        if not ai_files.bundle_tests(cfg, db, cat, store, t, evidence):
            flash("No AI prompts to bundle yet; collect evidence first, or choose all tests.")
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        # The build can take minutes (re-render prompts, copy evidence, zip); run it in the
        # background so the tester can keep working and download the zip when it is ready.
        try:
            if anonymize:                    # the background build reads the terms from this file
                ai_files.save_extra(cfg, t, request.form.get("extra", ""))
            bundle_run.start(cfg, t, evidence=evidence, scrub=scrub, anonymize=anonymize, batch=batch,
                             actor=g.user["username"])
        except bundle_run.BundleRunError as e:
            flash(str(e))
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        flash("Building the evidence bundle in the background. Reload to see when it is ready to download.")
        return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")

    @app.get("/t/<name>/ai/bundle-download")
    @admin_required
    def ai_bundle_download(name: str):
        t = load_target(name)
        st = bundle_run.status(cfg, t)
        if not st or not st.get("ready"):
            flash("No finished bundle to download yet.")
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        return send_file(bundle_run.zip_path(cfg, t), mimetype="application/zip",
                         as_attachment=True,
                         download_name=f"{t.name}-ai-{'anon-' if st.get('anonymize') else ''}bundle.zip")

    @app.post("/t/<name>/ai/answers-upload")
    @admin_required
    def ai_answers_upload(name: str):
        t = load_target(name)
        uploads = [(f.filename or "", f.read()) for f in request.files.getlist("files") if f and f.filename]
        if not uploads:
            flash("Choose the answer files (WSTG-XXXX-NN.json) or a zip of them first.")
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        res = ai_files.save_uploaded_answers(cfg, t, uploads)
        flash(f"Uploaded {len(res['saved'])} answer file(s) to {ai_files.folder(cfg, t) / 'answers'}."
              + (" After an anonymized bundle, press De-anonymize answers before importing." if res["saved"] else ""))
        for r in res["rejected"][:20]:
            flash(f"Not uploaded - {r}")
        if len(res["rejected"]) > 20:
            flash(f"... and {len(res['rejected']) - 20} more not uploaded")
        return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")

    @app.post("/t/<name>/ai/deanonymize")
    @admin_required
    def ai_deanonymize(name: str):
        t = load_target(name)
        try:
            res = ai_files.deanonymize_answers(cfg, t)
        except FileNotFoundError as e:
            flash(str(e))
            return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")
        flash(f"De-anonymized {len(res['restored'])} answer file(s), "
              f"{len(res['unchanged'])} already real. Now import the answers.")
        return redirect(url_for("wstg_index", name=t.name) + "#ai-bulk")

    @app.post("/t/<name>/wstg/<test_id>/reset")
    @admin_required
    def wstg_reset(name: str, test_id: str):
        t = load_target(name)
        if test_id not in cat.scenarios:
            abort(404)
        out = ai_review.reset_test(db, t, test_id, g.user["username"])
        flash(f"{test_id} reset: {out['verdicts']} step verdict(s) and {out['ai_reviews']} AI review(s) removed."
              " Evidence, tester comments, and findings are kept.")
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id))

    @app.post("/t/<name>/wstg/<test_id>/steps/<int:n>/collect")
    @admin_required
    def wstg_step_collect(name: str, test_id: str, n: int):
        """Save the step's input box as its input_list evidence (a new version when the
        text changed) and queue a collection of its `collects` evidence."""
        t = load_target(name)
        sc = cat.scenarios.get(test_id)
        if not sc or not 1 <= n <= len(sc.steps) or not sc.steps[n - 1].collects:
            abort(404)
        st = sc.steps[n - 1]
        back = redirect(url_for("wstg_page", name=t.name, test_id=test_id) + f"#step-{n}")
        text = request.form.get("text", "").replace("\r\n", "\n").strip()
        try:
            if text != ai_files.list_text(store, t, st.input_list):
                v = store.load(t.name, st.input_list)
                if v and v.items and v.items[0].type == "text" and text:
                    store.edit_item(t, st.input_list, 0, text=text, actor=g.user["username"])
                elif v and v.items and v.items[0].type == "text":
                    store.remove_item(t, st.input_list, 0, g.user["username"])
                elif text:
                    store.add_text(t, st.input_list, text, "entry list", g.user["username"])
            job = rmod.enqueue(db, cat, t, "", g.user["username"], evidence_id=st.collects, force=True)
        except (evmod.EvidenceError, rmod.RunError) as e:
            flash(f"Not collected: {e}")
            return back
        flash(f"Queued job {job}: {cat.evidence[st.collects].title} is being collected by the worker."
              " Reload this page in a moment to see the result.")
        return back

    @app.post("/t/<name>/wstg/<test_id>/steps/<int:n>")
    @admin_required
    def wstg_step_verdict(name: str, test_id: str, n: int):
        t = load_target(name)
        sc = cat.scenarios.get(test_id)
        if not sc or not 1 <= n <= len(sc.steps):
            abort(404)
        verdict = "-" if "reset" in request.form else request.form.get("verdict", "-")
        try:
            tmod.set_verdict(db, t, test_id, n, verdict, g.user["username"])
        except tmod.TargetError as e:
            flash(str(e))
        return redirect(url_for("wstg_page", name=t.name, test_id=test_id) + f"#step-{n}")
