"""Run the approved Nuclei plan in docker as a worker job (mode 'nuclei').

    docker run --name wstg-nuclei-<job> --memory M --memory-swap M --user UID:GID
        -v <tmp>:/work:rw -v <nuclei-templates>:/templates:ro -e HOME=/work/.home
        -e DISABLE_NUCLEI_TEMPLATES_*_DOWNLOAD=true [--add-host <fqdn>:<origin ip>]
        <WSTG_NUCLEI_IMAGE> -config /work/plan.yaml -jle /work/results.jsonl
        -elog /work/errors.jsonl -duc -ni -nc -stats -si 60 [-proxy http://host:port]

Preconditions, checked when the job is queued and again by the worker before it starts: an
FQDN target; the approved plan of the selected tag whose sha256 matches (and, in the worker, is
still the plan the job was queued for); the plan's targets equal to the scope record's base
URL and its keys inside the fence of nuclei.check_text; a valid scope record; an authorized
origin IP for an origin-direct tag; the pinned image pulled; the templates folder present; the
owner's agreement. The argv forces no update check, no out-of-band server and no colour,
whatever the plan says. The results (JSONL), the plan and the log are stored as a version of
nuclei-report and the hits indexed (nuclei.py).
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import nuclei
from . import scanjob
from . import targets as tmod
from .config import Config

SCANNER = nuclei.SCANNER        # jobs.mode, container wstg-nuclei-<job>, log _nuclei-run/
WORKDIR = "/work"
EVIDENCE_ID = nuclei.EVIDENCE_ID
_NO_DOWNLOAD = ("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "DISABLE_NUCLEI_TEMPLATES_GITHUB_DOWNLOAD",
                "DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD", "DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD",
                "DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD")


class NucleiRunError(scanjob.ScanJobError):
    pass


def check(cfg: Config, db: dbmod.Database, t: tmod.Target, plan_id: int | None = None) -> dict:
    """Every precondition but the agreement and the image. Returns {"plan": approved row,
    "add_host": (fqdn, ip)}; raises NucleiRunError with the first problem."""
    from . import zapgen
    if t.type != "fqdn":
        raise NucleiRunError("a Nuclei run needs an FQDN target")
    try:
        row = nuclei.approved(db, t)
    except nuclei.NucleiError as e:
        raise NucleiRunError(str(e)) from None
    if plan_id is not None and row["id"] != plan_id:
        raise NucleiRunError(f"the approved plan changed since the run was queued (#{plan_id} -> #{row['id']}); "
                             "start it again")
    scope = tmod.get_scope(db, t)
    probs = tmod.scope_problems(scope)
    if probs:
        raise NucleiRunError("the scope record does not allow it: " + "; ".join(probs))
    try:
        urls, _ = zapgen.scope_paths(scope, scope.base_url or f"https://{t.name}")
        tmod.check_command(t, scope, [urls[0]], passive=False)
        nuclei.check_text(row["text"], urls)
    except (zapgen.ZapError, tmod.ScopeError) as e:
        raise NucleiRunError(str(e)) from None
    except nuclei.NucleiError as e:
        raise NucleiRunError(f"the approved plan no longer fits the scope record ({e}); generate the plan again "
                             "and approve it") from None
    prob = nuclei.templates_problem(cfg)
    if prob:
        raise NucleiRunError(prob)
    try:
        add_host = scanjob.origin_host(db, t, scope)
    except scanjob.ScanJobError as e:
        raise NucleiRunError(str(e)) from None
    return {"plan": row, "add_host": add_host}


def image_present(cfg: Config) -> tuple[bool, str]:
    return scanjob.image_present(cfg.nuclei_image)


def preconditions(cfg: Config, db: dbmod.Database, t: tmod.Target) -> list[dict]:
    """For the page: each condition with ok / detail (the agreement is the form's box)."""
    out = []
    try:
        row = nuclei.approved(db, t)
        out.append({"label": "approved plan, hash matches", "ok": True,
                    "detail": f"#{row['id']} sha256 {row['sha256'][:12]}"})
        try:
            check(cfg, db, t)
            out.append({"label": "scope record and templates", "ok": True,
                        "detail": "valid; the plan's targets match the scope record"})
        except NucleiRunError as e:
            out.append({"label": "scope record and templates", "ok": False, "detail": str(e)})
    except nuclei.NucleiError as e:
        out.append({"label": "approved plan, hash matches", "ok": False, "detail": str(e)})
    ok, detail = image_present(cfg)
    out.append({"label": "docker image", "ok": ok, "detail": detail})
    return out


def enqueue(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, actor: str, *,
            agree: bool) -> int:
    from . import runner as rmod
    if not agree:
        raise NucleiRunError("Nuclei sends attack-like requests to the target: confirm the owner agreed (--agree)")
    ok = check(cfg, db, t)
    present, detail = image_present(cfg)
    if not present:
        raise NucleiRunError(detail)
    ev = cat.evidence.get(EVIDENCE_ID)
    if not ev:
        raise NucleiRunError(f"{EVIDENCE_ID} is not in the catalog")
    try:
        job_id = rmod._insert_job(db, t, SCANNER, actor, [ev], evidence_id=EVIDENCE_ID, force=True)
    except rmod.RunError as e:
        raise NucleiRunError(str(e)) from None
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET scan_plan = ? WHERE id = ?", (ok["plan"]["id"], job_id))
        db.audit(conn, actor, "nuclei.run.enqueue", target=t.name, job=job_id, plan=ok["plan"]["id"],
                 sha256=ok["plan"]["sha256"], image=cfg.nuclei_image, agree=True)
    return job_id


def cancel(db: dbmod.Database, job_id: int, actor: str) -> None:
    from . import runner as rmod
    rmod.cancel(db, job_id, actor)


# ---- the docker command ----------------------------------------------------------------

def build_argv(cfg: Config, job_id: int, workdir: Path, add_host: tuple[str, str]) -> list[str]:
    d_proxy, host, port = scanjob.proxy_endpoint(cfg.http_proxy)
    argv = [scanjob.DOCKER, "run", "--name", scanjob.container_name(SCANNER, job_id),
            "--memory", cfg.nuclei_memory, "--memory-swap", cfg.nuclei_memory,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{workdir}:{WORKDIR}:rw",
            "-v", f"{cfg.nuclei_templates_dir()}:{nuclei.MOUNT}:ro",
            "-e", f"HOME={WORKDIR}/.home"]
    for name in _NO_DOWNLOAD:
        argv += ["-e", f"{name}=true"]
    argv += scanjob.add_host_args(add_host)
    argv += d_proxy
    argv += [cfg.nuclei_image, "-config", f"{WORKDIR}/plan.yaml", "-jle", f"{WORKDIR}/results.jsonl",
             "-elog", f"{WORKDIR}/{nuclei.ERROR_LOG}", "-duc", "-ni", "-nc", "-stats", "-si", "60"]
    if host:
        argv += ["-proxy", f"http://{host}:{port}"]
    return argv


def log_path(cfg: Config, t: tmod.Target, job_id: int) -> Path:
    return scanjob.log_path(cfg, t, SCANNER, job_id)


def log_tail(cfg: Config, t: tmod.Target, job_id: int, lines: int = scanjob.LOG_TAIL) -> str:
    return scanjob.log_tail(log_path(cfg, t, job_id), lines)


def run_job(runner, job_id: int) -> str:
    """Worker entry for a mode='nuclei' job (runner.Runner.run_job dispatches here)."""
    return scanjob.run_single(runner, job_id, SCANNER, lambda job, t, _secrets: _run(runner, job, t))


def _run(runner, job: dict, t: tmod.Target):
    from .runner import Outcome
    db, cfg, store = runner.db, runner.cfg, runner.store
    job_id = job["id"]
    try:
        ok = check(cfg, db, t, job["scan_plan"])
        scanjob.proxy_endpoint(cfg.http_proxy)      # refuses a proxy URL with credentials
    except scanjob.ScanJobError as e:
        return Outcome("refused", str(e))
    present, detail = image_present(cfg)
    if not present:
        return Outcome("failed", detail)

    tmp = store.begin(t, EVIDENCE_ID)
    os.chmod(tmp, 0o700)
    (tmp / "plan.yaml").write_text(ok["plan"]["text"])
    (tmp / ".home").mkdir()
    argv = build_argv(cfg, job_id, tmp, ok["add_host"])
    (tmp / "command.txt").write_text(" ".join(argv) + "\n")
    info = nuclei.templates_info(cfg)
    log = log_path(cfg, t, job_id)
    try:
        res = scanjob.run_container(runner, SCANNER, job_id, argv, cwd=tmp, log=log, secret_env={}, secrets=[],
                                    timeout=cfg.nuclei_timeout)
    except scanjob.ScanJobError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return Outcome("failed", str(e))
    message, exit_code = res.message, res.exit_code
    shutil.rmtree(tmp / ".home", ignore_errors=True)
    shutil.copyfile(log, tmp / "nuclei.log")
    results, elog = tmp / "results.jsonl", tmp / nuclei.ERROR_LOG
    for p in (results, elog):
        if p.is_symlink():
            p.unlink()
    stats = nuclei.log_stats(log.read_text(errors="replace"))
    errs = nuclei.error_summary(elog.read_bytes()) if elog.is_file() else None
    (tmp / "errors-summary.txt").write_text(nuclei.summary_text(stats, errs))
    parsed = None
    if not message and exit_code != 0:
        message = scanjob.exit_reason(res, cfg.nuclei_memory, "WSTG_NUCLEI_MEMORY") or \
            f"nuclei ended with exit code {exit_code}; see the log"
    if not message:
        data = results.read_bytes() if results.is_file() else b""
        try:
            parsed = nuclei.parse(data) if data.strip() else {"hits": [], "bad_lines": 0, "truncated": False}
        except nuclei.NucleiError as e:
            message = f"the results cannot be read: {e}"
    status = "failed" if message else "complete"
    items = [evmod.Item("text", "nuclei.log", "", 0, caption="Nuclei log", mime="text/plain"),
             evmod.Item("text", "plan.yaml", "", 0, caption="plan run (approved)", mime="text/plain")]
    items.append(evmod.Item("text", "errors-summary.txt", "", 0, mime="text/plain",
                            caption="what Nuclei said: matches, request errors, templates not run"))
    if results.is_file():
        n = len(parsed["hits"]) if parsed else None
        items.append(evmod.Item("file", "results.jsonl", "", 0, name="results.jsonl",
                                caption="no match: Nuclei found nothing (an empty file)" if n == 0
                                else (f"{n} hit(s)" if n else "")))
    if elog.is_file():
        items.append(evmod.Item("file", nuclei.ERROR_LOG, "", 0, name=nuclei.ERROR_LOG,
                                caption="Nuclei error log: requests that ended in an error (not tested)"))
    notes = nuclei.run_warnings(stats, errs)
    if parsed:
        parts = [f"{len(parsed['hits'])} hits"]
        if stats["errors"]:
            parts.append(f"{stats['errors']} request errors")
        if stats["runtime_errors"]:
            parts.append(f"{stats['runtime_errors']} templates not run")
        summary = f"Nuclei run ({'; '.join(parts)})"
    else:
        summary = f"Nuclei run failed: {message}"
    v = store.commit(t, EVIDENCE_ID, tmp, source="auto", actor="worker", status=status, summary=summary,
                     items=items,
                     extra_meta={"argv": argv, "exit_code": exit_code, "started_at": res.started_at,
                                 "duration_s": res.duration_s, "tool": "docker", "image": cfg.nuclei_image,
                                 "job_id": job_id, "scan_plan": job["scan_plan"], "plan_sha256": ok["plan"]["sha256"],
                                 "templates": info, "proxy": bool(cfg.http_proxy), "message": message,
                                 "run_stats": stats,
                                 "resolve": f"{ok['add_host'][0]}:{ok['add_host'][1]}" if ok["add_host"][0] else None,
                                 "files": {"command.txt": {}}})
    if status != "complete":
        return Outcome("cancelled" if res.cancelled else "failed", message, v.version, exit_code)
    rep = nuclei.index_report(db, runner.cat, t, "results.jsonl", v.version, "worker", parsed=parsed, job=job_id,
                              notes=notes)
    msg = f"{rep['hits']} hit(s); {info['files']} templates read"
    if rep["warnings"]:
        msg += "; " + "; ".join(rep["warnings"])
    return Outcome("complete", msg, v.version, exit_code)


def recover_containers(db: dbmod.Database, job_ids: list[int]) -> None:
    """Stop and remove the containers of Nuclei jobs whose worker is gone (runner.recover)."""
    for jid in job_ids:
        row = db.one("SELECT mode FROM jobs WHERE id = ?", (jid,))
        if row and row["mode"] == SCANNER:
            scanjob.stop_container(SCANNER, jid)
            scanjob.remove_container(SCANNER, jid)


def active(db: dbmod.Database, t: tmod.Target) -> dict | None:
    return scanjob.latest_job(db, t, SCANNER)
