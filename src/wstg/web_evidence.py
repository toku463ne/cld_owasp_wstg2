"""Evidence pages: view a version, add images / files / text, edit, remove, download.

Evidence of the parent domain is shown on the domain target's pages; an FQDN
page that links to it is redirected there. Every write needs the admin role.
"""

from __future__ import annotations

import shlex

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request, send_file,
                   url_for)

from . import catalog as catmod
from . import evidence as evmod
from . import runner as rmod
from . import tags as tagmod
from . import targets as tmod
from .web import admin_required, login_required


LOG_TAIL = 200   # lines of stdout/stderr shown for a failed collection


def _placeholders(store: evmod.Store, t: tmod.Target) -> dict[str, str]:
    """Placeholder values for rendering an evidence description (e.g. {fqdn}).

    Uses the scope's base URL/port when a scope record exists; falls back to the
    target name so a description still shows a concrete command without one.
    """
    try:
        return tmod.placeholder_values(store.cfg, t, tmod.get_scope(store.db, t))
    except tmod.TargetError:
        values = {"domain": t.domain or "{domain}"}
        if t.type == "fqdn":
            values.update(fqdn=t.name, base_url=f"https://{t.name}", port="443")
        return values


def input_rows(store: evmod.Store, cat: catmod.Catalog, t: tmod.Target, ev: catmod.Evidence) -> list[dict]:
    """The evidence an automatic collection reads (`inputs`), each with its owner target,
    newest complete version, whether it is newer than the one this evidence read, and
    whether its newest collection failed - so the page can
    say which one to collect (or capture) again, with a link."""
    rows = []
    newer = set(rmod.stale_inputs(store, cat, t, ev))
    for iid in ev.inputs:
        iev = cat.evidence.get(iid)
        if not iev:
            continue
        owner = tmod.evidence_owner(t, iev.target_type)
        ot = tmod.get(store.db, owner) if owner else None
        latest = store.load(owner, iid) if owner else None
        newest = store.newest_row(ot, iid) if ot else None
        rows.append({"ev": iev, "owner": owner, "latest": latest, "newer": iid in newer,
                     "failed": bool(newest and newest["status"] == "failed"),
                     "files": [it.name or it.caption or it.file for it in latest.items][:12] if latest else [],
                     "more": max(0, len(latest.items) - 12) if latest else 0})
    return rows


def shell_commands(store: evmod.Store, cat: catmod.Catalog, t: tmod.Target, ev: catmod.Evidence) -> dict:
    """Commands to copy for an automatic evidence, run from the project directory on the
    tool's host: `run` - the evidence command itself with placeholders and input folders
    filled in (prints to the terminal, stores nothing; only when it writes no files under
    {out}); `collect` - the CLI that collects and stores it like the Collect button.
    A project tool (wstg-*) gets a `uv run` prefix. A proxy password is masked."""
    out = {"collect": f"uv run wstg collect {shlex.quote(t.name)} --evidence {ev.id} --force --run"}
    if ev.kind != "auto" or ev.target_type != t.type or any("{out}" in a for a in ev.argv):
        return out
    try:
        values = tmod.placeholder_values(store.cfg, t, tmod.get_scope(store.db, t))
        _, _, shown = rmod.build_argv(ev, values, store.cfg.http_proxy, store.cfg.pause,
                                      rmod.input_paths(store.cfg, t, ev, cat))
    except (tmod.TargetError, rmod.RunError):
        return out
    if ev.fqdn_targets or any(catmod.PLACEHOLDER_RE.search(a) or catmod.EV_REF_RE.search(a) for a in shown):
        return out
    out["run"] = ("uv run " if shown and shown[0].startswith("wstg") else "") + shlex.join(shown)
    return out


def register(app: Flask, store: evmod.Store, cat: catmod.Catalog) -> None:

    def resolve(name: str, eid: str) -> tuple[tmod.Target, catmod.Evidence]:
        t = tmod.get(store.db, name)
        ev = cat.evidence.get(eid)
        if not t or not ev:
            abort(404)
        owner = tmod.evidence_owner(t, ev.target_type)
        if owner is None:
            abort(404)
        if owner != t.name:
            if request.method != "GET":
                abort(400, "write to the owner target")
            abort(redirect(url_for("evidence_page", name=owner, eid=eid)))
        g.target = t
        return t, ev

    def back(t, eid):
        return redirect(url_for("evidence_page", name=t.name, eid=eid))

    @app.get("/t/<name>/evidence/<eid>")
    @login_required
    def evidence_page(name: str, eid: str):
        t, ev = resolve(name, eid)
        v = request.args.get("v", type=int)
        version = store.load(t.name, eid, v)
        if v and not version:
            abort(404)
        texts = {}
        if version:
            for i, it in enumerate(version.items):
                if it.type == "text":
                    texts[i] = (version.path / it.file).read_text(errors="replace")
        history = store.history(t, eid)
        latest = store.load(t.name, eid)
        # The newest collection failed: show its command and output right away.
        failed, failed_logs = None, []
        newest = store.newest_row(t, eid)
        if not v and newest and newest["status"] == "failed":
            failed = store.load(t.name, eid, newest["version"])
            if failed:
                for it in failed.items:
                    if it.type == "text" and it.file.endswith(".txt"):
                        lines = (failed.path / it.file).read_text(errors="replace").splitlines()
                        cut = len(lines) > LOG_TAIL
                        failed_logs.append({"name": it.caption or it.file, "cut": len(lines) - LOG_TAIL if cut else 0,
                                            "text": "\n".join(lines[-LOG_TAIL:]) or "(empty)"})
        return render_template("evidence.html", tab="manual" if ev.kind == "manual" else "auto", ev=ev,
                               description=catmod.render(ev.description, _placeholders(store, t)),
                               question=catmod.render(ev.ask_owner, _placeholders(store, t)) if ev.ask_owner else "",
                               comment=tmod.evidence_comments(store.db, t, eid).get(eid),
                               version=version, texts=texts, history=history,
                               is_latest=bool(version and latest and version.version == latest.version),
                               used_by=cat.tests_using(eid), failed=failed, failed_logs=failed_logs,
                               inputs=input_rows(store, cat, t, ev) if ev.kind == "auto" else [],
                               shell=shell_commands(store, cat, t, ev) if ev.kind == "auto" else {},
                               capture=rmod.capture_status(store.cfg, t, ev) if ev.after_capture else None,
                               capture_ev=catmod.CAPTURE_KINDS.get(ev.after_capture, ("", ""))[0],
                               capture_role=catmod.CAPTURE_KINDS.get(ev.after_capture, ("", ""))[1],
                               latest_exists=latest is not None,
                               job_active=ev.kind == "auto" and rmod.active_job(store.db, t) is not None,
                               attempt=rmod.last_attempt(store.db, t, eid) if ev.kind == "auto" else None)

    @app.post("/t/<name>/evidence/<eid>/tags")
    @admin_required
    def evidence_tag(name: str, eid: str):
        """Put a tag on one version, or take it off (the version is kept either way)."""
        t, ev = resolve(name, eid)
        version = request.form.get("version", type=int)
        tag, remove = request.form.get("tag", ""), request.form.get("action") == "remove"
        try:
            if not version or not tag:
                raise tagmod.TagError("choose a tag")
            if remove:
                store.untag_version(t, eid, version, tag, g.user["username"])
            else:
                store.tag_version(t, eid, version, tag, g.user["username"])
            flash(f"Tag {tag} {'removed from' if remove else 'added to'} v{version}.")
        except (tagmod.TagError, evmod.EvidenceError) as e:
            flash(str(e))
        return back(t, eid)

    @app.post("/t/<name>/evidence/<eid>/images")
    @admin_required
    def evidence_add_images(name: str, eid: str):
        t, ev = resolve(name, eid)
        files = request.files.getlist("image")
        captions = request.form.getlist("caption")
        try:
            images = [(f.read(), captions[i] if i < len(captions) else "") for i, f in enumerate(files)]
            v = store.add_images(t, eid, images, g.user["username"])
        except evmod.EvidenceError as e:
            return jsonify(error=str(e)), 400
        return jsonify(ok=True, version=v.version)

    @app.post("/t/<name>/evidence/<eid>/file")
    @admin_required
    def evidence_add_file(name: str, eid: str):
        t, ev = resolve(name, eid)
        f = request.files.get("file")
        try:
            if not f or not f.filename:
                raise evmod.EvidenceError("choose a file")
            store.add_file(t, eid, f.read(), f.filename, request.form.get("caption", ""), g.user["username"])
            flash("File added.")
        except evmod.EvidenceError as e:
            flash(str(e))
        return back(t, eid)

    @app.post("/t/<name>/evidence/<eid>/text")
    @admin_required
    def evidence_add_text(name: str, eid: str):
        t, ev = resolve(name, eid)
        try:
            store.add_text(t, eid, request.form.get("text", ""), request.form.get("caption", ""),
                           g.user["username"])
            flash("Text added.")
        except evmod.EvidenceError as e:
            flash(str(e))
        return back(t, eid)

    @app.post("/t/<name>/evidence/<eid>/comment")
    @admin_required
    def evidence_comment(name: str, eid: str):
        t, ev = resolve(name, eid)
        comment = "" if "clear" in request.form else request.form.get("comment", "")
        collected = "collected" in request.form and "clear" not in request.form
        try:
            tmod.set_evidence_comment(store.db, t, eid, comment, collected, g.user["username"])
        except tmod.TargetError as e:
            flash(str(e))
        else:
            flash(f"{eid}: tester comment {'removed' if 'clear' in request.form else 'saved'}"
                  f"{' (marked collected)' if collected else ''}.")
        ret = request.form.get("return", "")
        if ret.startswith("/") and not ret.startswith("//"):
            return redirect(ret)
        return back(t, eid)

    @app.post("/t/<name>/evidence/<eid>/items/<int:index>/edit")
    @admin_required
    def evidence_edit_item(name: str, eid: str, index: int):
        t, ev = resolve(name, eid)
        try:
            store.edit_item(t, eid, index, caption=request.form.get("caption"),
                            text=request.form.get("text"), actor=g.user["username"])
            flash("Saved as a new version.")
        except evmod.EvidenceError as e:
            flash(str(e))
        return back(t, eid)

    @app.post("/t/<name>/evidence/<eid>/items/<int:index>/remove")
    @admin_required
    def evidence_remove_item(name: str, eid: str, index: int):
        t, ev = resolve(name, eid)
        try:
            store.remove_item(t, eid, index, g.user["username"])
            flash("Removed in a new version; earlier versions keep the item.")
        except evmod.EvidenceError as e:
            flash(str(e))
        return back(t, eid)

    @app.get("/t/<name>/evidence/<eid>/v/<int:v>/<path:rel>")
    @login_required
    def evidence_file(name: str, eid: str, v: int, rel: str):
        t, ev = resolve(name, eid)
        version = store.load(t.name, eid, v)
        if not version:
            abort(404)
        try:
            path = store.file_path(version, rel)
        except evmod.EvidenceError:
            abort(404)
        item = next((i for i in version.items if i.file == rel), None)
        # Only PNG/JPEG images (checked by magic bytes on upload) and plain text
        # are shown inline; everything else is a download, so an uploaded HTML
        # or SVG file never runs in the tool's origin.
        if item and item.type == "image" and item.mime in ("image/png", "image/jpeg"):
            resp = send_file(path, mimetype=item.mime)
        elif (item and item.type == "text") or rel.endswith(".txt"):
            resp = send_file(path, mimetype="text/plain; charset=utf-8")
        else:
            resp = send_file(path, mimetype="application/octet-stream", as_attachment=True,
                             download_name=(item.name if item and item.name else path.name))
        resp.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox"
        resp.headers["Cache-Control"] = "private, max-age=3600"
        return resp
