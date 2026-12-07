"""Run the approved ZAP plan as a worker job, in docker (`wstg zap-run`, Scanners > ZAP > Run).

    docker run --name wstg-zap-<job> --memory M --memory-swap M --user UID:GID
        -v <temp version folder>:/zap/wrk:rw -e HOME=/zap/wrk/.home -e ZAP_USER -e ZAP_PASS
        [--add-host <fqdn>:<origin ip>] [--add-host host.docker.internal:host-gateway]
        <WSTG_ZAP_IMAGE> zap.sh -cmd -autorun /zap/wrk/plan.yaml [-config network.connection.httpProxy...]

A job is queued only when all of these hold, and the worker checks them again before it
starts: an approved plan for the selected tag whose sha256 still matches, the owner's
agreement (--agree / the confirm box: ZAP's active scan sends attack traffic), and the
scope record - still valid, the base URL allowed, the plan's urls/includePaths equal to
what the scope gives today, and the tag's origin IP (origin-direct run) authorized.

Credentials (the plan's ${ZAP_USER} / ${ZAP_PASS}) are typed when the run is started; for a
plan with the login method 'session' (a CAPTCHA or MFA ZAP cannot pass), a person's session
cookie (${ZAP_SESSION_COOKIE}) is pasted, or taken from the latest browser capture's storage
state, instead. Before the container starts, that cookie is checked (zap_session.py): a
run whose cookie is logged out is refused before ZAP starts, unless the tester chose to run
anyway (jobs.session_check = 0). "Check session" on the page runs the same check alone.
They reach the worker through a one-time 0600 file in a RAM-backed runtime folder
($XDG_RUNTIME_DIR/wstg2, else /dev/shm), deleted as the job starts (or is cancelled), and
reach the container as environment variables of the docker client (`-e NAME` without a
value), so they are in no argv, YAML, log, database row or evidence file. While the
container runs, `docker inspect` shows them to whoever may use docker (root-equivalent).

Output: the version folder is mounted as /zap/wrk; ZAP writes its reports there (the
template's reportDir). The log streams to zap.log (credential values masked), and the
page shows its tail. Stop / cancel runs `docker stop`, then `docker kill`. A run that
was stopped, timed out (WSTG_ZAP_TIMEOUT) or produced no readable JSON report is stored
as a failed version; a complete one is indexed like an uploaded report (zap_report.py).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import targets as tmod
from . import resolve as resmod
from . import scanjob, zap_report, zap_session, zapgen
from .config import Config

EVIDENCE_ID = zap_report.EVIDENCE_ID
SCANNER = "zap"            # jobs.mode, container wstg-zap-<job>, log _zap-run/, secrets zap-<job>.json
DOCKER = scanjob.DOCKER
WORKDIR = "/zap/wrk"
HEAP_SHARE = 0.6           # JVM heap as a share of the container memory limit (the rest: the JVM's own
                           # memory and the spiderAjax browser, which run in the same container)


class ZapRunError(scanjob.ScanJobError):
    pass


# ---- preconditions ---------------------------------------------------------------------

def docker_env() -> dict[str, str]:
    return scanjob.docker_env()


def image_present(cfg: Config) -> tuple[bool, str]:
    return scanjob.image_present(cfg.zap_image)


def credential_kind(plan_row: dict) -> str:
    """What the run must be given: "login" (user + password), "session" (a person's session
    cookie) or "" (nothing: the plan does not log in)."""
    m = plan_row["plan"]["draft"]["auth"].get("method")
    return "" if m in (None, "", "none") else "session" if m == "session" else "login"


def needs_credentials(plan_row: dict) -> bool:
    return credential_kind(plan_row) != ""


MAX_COOKIE = 8192


def clean_cookie(text: str) -> str:
    """A pasted Cookie header ("Cookie: a=1; b=2" or "a=1; b=2") as one header value."""
    v = (text or "").strip()
    if v.lower().startswith("cookie:"):
        v = v[7:].strip()
    if any(c in v for c in "\r\n\x00"):
        raise ZapRunError("the Cookie header must be one line")
    if not v or "=" not in v:
        raise ZapRunError("give the Cookie header as name=value; name2=value2")
    if len(v) > MAX_COOKIE:
        raise ZapRunError(f"the Cookie header is longer than {MAX_COOKIE} characters")
    return v


def capture_session(cfg: Config, db: dbmod.Database, t: tmod.Target, plan_row: dict | None = None) -> tuple[str, dict]:
    """(Cookie header, info) for the target's base URL from the latest har-browse capture's
    storage state: the logged-in role the plan was built from first, else the newest
    logged-in one. Expired cookies are left out. Raises ZapRunError when there is none."""
    from . import entrypoints as ep
    from . import har as harmod
    from . import session as se
    store = evmod.Store(cfg, db)
    v = store.load(t.name, "har-browse")
    if not v:
        raise ZapRunError("har-browse is not collected under this tag: capture a logged-in session first "
                          "(Tools > Browser capture)")
    scope = tmod.get_scope(db, t)
    sp = urlsplit(scope.base_url or f"https://{t.name}")
    want = ((plan_row or {}).get("plan") or {}).get("draft", {}).get("auth", {}).get("role", "")
    ended = {harmod._role(f.name) for f in ep._files(v.path)
             if f.suffix.lower() == ".har" and se.logout_index(harmod._load(f) or []) is not None}
    cands = []
    for f in ep._files(v.path):
        name = re.sub(r"^\d{3}-", "", f.name)
        if not (name.startswith("storage-state") and f.suffix.lower() == ".json"):
            continue
        role = ep._STAMP_RE.sub("", name[len("storage-state"):-5].lstrip("-_")) or "session"
        if harmod._ANON_ROLE_RE.match(role) or se.DEDICATED_ROLE_RE.match(role):
            continue
        try:
            state = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        cookie = ep.cookie_header(state, sp.scheme, sp.hostname or t.name, sp.path or "/")
        if cookie:
            cands.append((role == want, f.stat().st_mtime, role, f.name, cookie))
    if not cands:
        raise ZapRunError(f"har-browse v{v.version} has no logged-in session cookie for {sp.hostname} that is "
                          "still valid: capture a logged-in session again, or paste the Cookie header")
    cands.sort(reverse=True)
    _, mtime, role, fname, cookie = cands[0]
    info = {"version": v.version, "role": role, "file": fname, "cookies": len(cookie.split(";")),
            "saved_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(mtime)),
            "logged_out": role in ended}
    return cookie, info


def origin_host(db: dbmod.Database, t: tmod.Target, scope: tmod.Scope) -> tuple[str, str]:
    """(fqdn, ip) for --add-host when the selected tag runs origin-direct, else ("", "")."""
    try:
        return scanjob.origin_host(db, t, scope)
    except scanjob.ScanJobError as e:
        raise ZapRunError(str(e)) from None


def check(cfg: Config, db: dbmod.Database, t: tmod.Target, config_id: int | None = None) -> dict:
    """Every precondition but the agreement. Returns {"plan": approved row, "yaml": text,
    "add_host": (fqdn, ip)}; raises ZapRunError with the first problem."""
    if t.type != "fqdn":
        raise ZapRunError("a ZAP run needs an FQDN target")
    try:
        text, row = zapgen.approved_yaml(db, t)
    except zapgen.ZapError as e:
        raise ZapRunError(str(e)) from None
    if config_id is not None and row["id"] != config_id:
        raise ZapRunError(f"the approved plan changed since the run was queued (#{config_id} -> #{row['id']}); "
                          "start it again")
    scope = tmod.get_scope(db, t)
    probs = tmod.scope_problems(scope)
    if probs:
        raise ZapRunError("the scope record does not allow it: " + "; ".join(probs))
    draft = row["plan"]["draft"]
    try:
        urls, include = zapgen.scope_paths(scope, scope.base_url or f"https://{t.name}")
        tmod.check_command(t, scope, [urls[0]], passive=False)
    except (zapgen.ZapError, tmod.ScopeError) as e:
        raise ZapRunError(str(e)) from None
    if urls != draft["urls"] or include != draft["include"]:
        raise ZapRunError("the scope record changed since the plan was approved; generate the plan again and "
                          "approve it")
    add_host = origin_host(db, t, scope)
    return {"plan": row, "yaml": text, "add_host": add_host}


def preconditions(cfg: Config, db: dbmod.Database, t: tmod.Target) -> list[dict]:
    """For the page: each condition with ok / detail (the agreement is the form's box)."""
    out = []
    try:
        _, row = zapgen.approved_yaml(db, t)
        out.append({"label": "approved plan, hash matches", "ok": True,
                    "detail": f"#{row['id']} sha256 {row['sha256'][:12]}"})
    except zapgen.ZapError as e:
        out.append({"label": "approved plan, hash matches", "ok": False, "detail": str(e)})
    try:
        check(cfg, db, t)
        out.append({"label": "scope record", "ok": True, "detail": "valid; the plan's scope matches it"})
    except ZapRunError as e:
        if out[0]["ok"]:
            out.append({"label": "scope record", "ok": False, "detail": str(e)})
    ok, detail = image_present(cfg)
    out.append({"label": "docker image", "ok": ok, "detail": detail})
    return out


# ---- session check ---------------------------------------------------------------------

def session_check(runner, t: tmod.Target, ok: dict, cookie: str) -> dict:
    """zap_session.check for the approved plan `ok` (from check()) with the job's environment:
    the upstream proxy and, on an origin-direct tag, the same IP as the container's --add-host."""
    scope = tmod.get_scope(runner.db, t)
    fqdn, ip = ok["add_host"]
    env = runner.env(resmod.entry(fqdn, scope.base_port, ip) if fqdn else "")
    return zap_session.check(ok["plan"], ok["yaml"], scope.base_url or f"https://{t.name}", cookie, env,
                             scope_ok=lambda u: tmod.check_command(t, scope, [u], passive=False))


def check_session_now(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, actor: str, *,
                      cookie: str = "", cookie_from_capture: bool = False) -> dict:
    """The session check alone (page button, `wstg zap-session-check`): no job, no ZAP. Two GETs
    of one page of the target, with and without the cookie."""
    from . import runner as rmod
    ok = check(cfg, db, t)
    if credential_kind(ok["plan"]) != "session":
        raise ZapRunError("the approved plan does not use a person's session cookie: nothing to check")
    if cookie_from_capture:
        cookie, info = capture_session(cfg, db, t, ok["plan"])
        source = f"har-browse v{info['version']} {info['role']}"
    else:
        cookie, source = clean_cookie(cookie), "pasted"
    res = session_check(rmod.Runner(cfg, db, cat, evmod.Store(cfg, db)), t, ok, cookie)
    with db.tx() as conn:
        db.audit(conn, actor, "zap.session.check", target=t.name, state=res["state"], url=res["url"], session=source)
    res["source"] = source
    return res


# ---- credentials hand-over -------------------------------------------------------------

def runtime_dir() -> Path:
    return scanjob.runtime_dir()


def _cred_path(job_id: int) -> Path:
    return scanjob.secrets_path(SCANNER, job_id)


def put_credentials(job_id: int, user: str = "", password: str = "", cookie: str = "") -> None:
    scanjob.put_secrets(SCANNER, job_id, {"user": user, "password": password, "cookie": cookie})


def take_credentials(job_id: int) -> dict | None:
    """Read and delete the credentials of a job (None when there are none)."""
    return scanjob.take_secrets(SCANNER, job_id)


def drop_credentials(job_id: int) -> None:
    scanjob.drop_secrets(SCANNER, job_id)


# ---- queueing --------------------------------------------------------------------------

def enqueue(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, actor: str, *,
            agree: bool, user: str = "", password: str = "", cookie: str = "",
            cookie_from_capture: bool = False, session_check: bool = True) -> int:
    from . import runner as rmod
    if not agree:
        raise ZapRunError("ZAP's active scan sends attack traffic: confirm the owner agreed (--agree)")
    ok = check(cfg, db, t)
    present, detail = image_present(cfg)
    if not present:
        raise ZapRunError(detail)
    kind = credential_kind(ok["plan"])
    source = ""
    if kind == "login" and not (user and password):
        raise ZapRunError("the plan logs in: give the scan user's name and password")
    if kind == "session":
        user = password = ""
        if cookie_from_capture:
            cookie, info = capture_session(cfg, db, t, ok["plan"])
            source = f"har-browse v{info['version']} {info['role']}"
        else:
            cookie = clean_cookie(cookie)
            source = "pasted"
    else:
        cookie = ""
    ev = cat.evidence.get(EVIDENCE_ID)
    if not ev:
        raise ZapRunError(f"{EVIDENCE_ID} is not in the catalog")
    try:
        job_id = rmod._insert_job(db, t, "zap", actor, [ev], evidence_id=EVIDENCE_ID, force=True)
    except rmod.RunError as e:
        raise ZapRunError(str(e)) from None
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET zap_config = ?, session_check = ? WHERE id = ?",
                     (ok["plan"]["id"], 1 if (session_check or kind != "session") else 0, job_id))
        db.audit(conn, actor, "zap.run.enqueue", target=t.name, job=job_id, config=ok["plan"]["id"],
                 sha256=ok["plan"]["sha256"], image=cfg.zap_image, agree=True, session=source or None,
                 session_check=None if kind != "session" else bool(session_check))
    if (user and password) or cookie:
        put_credentials(job_id, user, password, cookie)
    return job_id


def cancel(db: dbmod.Database, job_id: int, actor: str) -> None:
    from . import runner as rmod
    rmod.cancel(db, job_id, actor)
    if (db.one("SELECT status FROM jobs WHERE id = ?", (job_id,)) or {}).get("status") == "cancelled":
        drop_credentials(job_id)            # never started: nobody will read them


# ---- the docker command ----------------------------------------------------------------

def container_name(job_id: int) -> str:
    return scanjob.container_name(SCANNER, job_id)


def _heap(memory: str) -> str:
    n, unit = int(memory[:-1]), memory[-1]
    mb = {"k": n / 1024, "m": n, "g": n * 1024}[unit]
    return f"-Xmx{max(256, int(mb * HEAP_SHARE))}m"


def proxy_args(proxy: str) -> tuple[list[str], list[str]]:
    """(docker args, zap.sh args) for an upstream proxy URL (WSTG_HTTP_PROXY)."""
    try:
        docker, host, port = scanjob.proxy_endpoint(proxy)
    except scanjob.ScanJobError as e:
        raise ZapRunError(str(e)) from None
    if not host:
        return [], []
    return docker, ["-config", "network.connection.httpProxy.enabled=true",
                    "-config", f"network.connection.httpProxy.host={host}",
                    "-config", f"network.connection.httpProxy.port={port}"]


def build_argv(cfg: Config, job_id: int, workdir: Path, add_host: tuple[str, str], *,
               kind: str) -> list[str]:
    d_proxy, z_proxy = proxy_args(cfg.http_proxy)
    argv = [DOCKER, "run", "--name", container_name(job_id),
            "--memory", cfg.zap_memory, "--memory-swap", cfg.zap_memory,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{workdir}:{WORKDIR}:rw", "-e", f"HOME={WORKDIR}/.home"]
    if kind == "login":                                        # values come from the docker client's environment
        argv += ["-e", "ZAP_USER", "-e", "ZAP_PASS"]
    elif kind == "session":
        argv += ["-e", "ZAP_SESSION_COOKIE"]
    argv += scanjob.add_host_args(add_host)
    argv += d_proxy
    argv += [cfg.zap_image, "zap.sh", "-cmd", "-autorun", f"{WORKDIR}/plan.yaml", *z_proxy]
    return argv


# ---- running ---------------------------------------------------------------------------

def log_path(cfg: Config, t: tmod.Target, job_id: int) -> Path:
    return scanjob.log_path(cfg, t, SCANNER, job_id)


def log_tail(cfg: Config, t: tmod.Target, job_id: int, lines: int = scanjob.LOG_TAIL) -> str:
    return scanjob.log_tail(log_path(cfg, t, job_id), lines)


def stop_container(job_id: int) -> None:
    scanjob.stop_container(SCANNER, job_id)


def run_job(runner, job_id: int) -> str:
    """Worker entry for a mode='zap' job (runner.Runner.run_job dispatches here)."""
    return scanjob.run_single(runner, job_id, SCANNER, lambda job, t, creds: _run(runner, job, t, creds))


def _run(runner, job: dict, t: tmod.Target, creds: dict | None):
    from .runner import Outcome
    db, cfg, store = runner.db, runner.cfg, runner.store
    job_id = job["id"]
    try:
        ok = check(cfg, db, t, job["zap_config"])
    except ZapRunError as e:
        return Outcome("refused", str(e))
    kind = credential_kind(ok["plan"])
    creds = creds or {}
    if (kind == "login" and not (creds.get("user") and creds.get("password"))) or \
            (kind == "session" and not creds.get("cookie")):
        what = "credentials" if kind == "login" else "session cookie"
        return Outcome("failed", f"the scan user's {what} are gone (the worker or host restarted before the "
                                 "run began); start the run again")
    present, detail = image_present(cfg)
    if not present:
        return Outcome("failed", detail)
    try:
        proxy_args(cfg.http_proxy)                 # refuses a proxy URL with credentials
    except ZapRunError as e:
        return Outcome("refused", str(e))
    sc = None
    if kind == "session" and job.get("session_check", 1):
        sc = session_check(runner, t, ok, creds["cookie"])
        if sc["state"] == "logged-out":
            return Outcome("failed", zap_session.summary(sc) + ". ZAP was not started: log in again (capture "
                           "again or paste a fresh Cookie header) and start the run again")

    tmp = store.begin(t, EVIDENCE_ID)
    os.chmod(tmp, 0o700)
    (tmp / "plan.yaml").write_text(ok["yaml"])
    home = tmp / ".home" / ".ZAP"
    home.mkdir(parents=True)
    (home / ".ZAP_JVM.properties").write_text(_heap(cfg.zap_memory) + "\n")
    (tmp / "reports").mkdir()
    argv = build_argv(cfg, job_id, tmp, ok["add_host"], kind=kind)
    (tmp / "command.txt").write_text(" ".join(argv) + "\n")
    log = log_path(cfg, t, job_id)
    secret_env, secrets = {}, []
    if kind == "login":
        secret_env = {"ZAP_USER": creds["user"], "ZAP_PASS": creds["password"]}
        secrets = [creds["password"], creds["user"]] if len(creds["user"]) >= 4 else [creds["password"]]
    elif kind == "session":
        secret_env = {"ZAP_SESSION_COOKIE": creds["cookie"]}
        secrets = scanjob.cookie_secrets(creds["cookie"])
    creds = None
    try:
        res = scanjob.run_container(runner, SCANNER, job_id, argv, cwd=tmp, log=log, secret_env=secret_env,
                                    secrets=secrets, timeout=cfg.zap_timeout)
    except scanjob.ScanJobError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return Outcome("failed", str(e))
    secret_env = {}
    message, cancelled, exit_code = res.message, res.cancelled, res.exit_code
    started, duration = res.started_at, res.duration_s

    shutil.rmtree(tmp / ".home", ignore_errors=True)    # ZAP's home: session data, not evidence
    shutil.copyfile(log, tmp / "zap.log")
    reports = sorted(p for p in (tmp / "reports").rglob("*") if p.is_file() and not p.is_symlink())
    json_reports = [p for p in reports if p.suffix.lower() == ".json"]
    parsed, data = None, b""
    if json_reports:
        data = json_reports[-1].read_bytes()
        try:
            parsed = zap_report.parse(data)
        except zap_report.ZapReportError as e:
            message = message or f"the JSON report cannot be read: {e}"
    elif not message:
        message = scanjob.exit_reason(res, cfg.zap_memory, "WSTG_ZAP_MEMORY") or \
            f"no JSON report in {WORKDIR}/reports (exit code {exit_code}); check the plan's report job"
    status = "failed" if message else "complete"
    items = [evmod.Item("text", "zap.log", "", 0, caption="ZAP log", mime="text/plain"),
             evmod.Item("text", "plan.yaml", "", 0, caption="plan run (approved)", mime="text/plain")]
    items += [evmod.Item("file", str(p.relative_to(tmp)), "", 0, name=p.name) for p in reports]
    v = store.commit(t, EVIDENCE_ID, tmp, source="auto", actor="worker", status=status,
                     summary="ZAP run" if status == "complete" else f"ZAP run failed: {message}", items=items,
                     extra_meta={"argv": argv, "exit_code": exit_code, "started_at": started, "duration_s": duration,
                                 "tool": "docker", "image": cfg.zap_image, "job_id": job_id,
                                 "zap_config": job["zap_config"], "plan_sha256": ok["plan"]["sha256"],
                                 "proxy": bool(cfg.http_proxy), "message": message,
                                 "resolve": f"{ok['add_host'][0]}:{ok['add_host'][1]}" if ok["add_host"][0] else None,
                                 "session_check": {k: sc[k] for k in ("state", "url", "reasons")} if sc else
                                 ("skipped" if kind == "session" else None),
                                 "files": {"command.txt": {}}})
    if status != "complete":
        return Outcome("cancelled" if cancelled else "failed", message, v.version, exit_code)
    rep = zap_report.index_report(db, runner.cat, t, data, json_reports[-1].name, v.version, "worker",
                                  parsed=parsed, job=job_id)
    msg = f"{rep['instances']} alert instance(s); exit code {exit_code}"
    if sc and sc["state"] != "logged-in":
        msg += "; " + zap_session.summary(sc)
    if rep["warnings"]:
        msg += "; " + "; ".join(rep["warnings"])
    return Outcome("complete", msg, v.version, exit_code)


def recover_containers(db: dbmod.Database, job_ids: list[int]) -> None:
    """Stop the containers of ZAP jobs whose worker is gone (runner.recover)."""
    for jid in job_ids:
        row = db.one("SELECT mode FROM jobs WHERE id = ?", (jid,))
        if row and row["mode"] == "zap":
            stop_container(jid)
            scanjob.remove_container(SCANNER, jid)
            drop_credentials(jid)


def active(db: dbmod.Database, t: tmod.Target) -> dict | None:
    return scanjob.latest_job(db, t, SCANNER)
