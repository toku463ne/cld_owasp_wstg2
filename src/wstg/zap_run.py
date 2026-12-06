"""Run the approved ZAP plan as a worker job, in docker (`wstg zap-run`, Tools > ZAP plan > Run).

    docker run --rm --name wstg-zap-<job> --memory M --memory-swap M --user UID:GID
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
state, instead.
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
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import tags as tagmod
from . import targets as tmod
from . import zap_report, zapgen
from .config import Config

EVIDENCE_ID = zap_report.EVIDENCE_ID
DOCKER = "docker"
WORKDIR = "/zap/wrk"
STOP_GRACE = 30            # seconds docker stop waits before it kills
POLL_SECONDS = 1.0
HEAP_SHARE = 0.75          # JVM heap as a share of the container memory limit
LOG_TAIL = 40
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class ZapRunError(Exception):
    pass


# ---- preconditions ---------------------------------------------------------------------

def docker_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONFIG",
                                                          "XDG_RUNTIME_DIR", "USER")}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return env


def image_present(cfg: Config) -> tuple[bool, str]:
    exe = shutil.which(DOCKER)
    if not exe:
        return False, "docker is not installed"
    try:
        r = subprocess.run([exe, "image", "inspect", "--format", "{{.Id}}", cfg.zap_image], capture_output=True,
                           text=True, timeout=30, env=docker_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"docker did not answer: {e}"
    if r.returncode != 0:
        err = (r.stderr or "").strip().splitlines()[-1:] or [""]
        if "permission denied" in err[0].lower():
            return False, "this user may not use docker (add it to the docker group, then log in again)"
        return False, f"image {cfg.zap_image} is not pulled (scripts/setup-kali.sh pulls it)"
    return True, cfg.zap_image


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
    tag = tagmod.selected(db, t)
    if not tag or not (tag.get("origin") or ""):
        return "", ""
    ip, port = tagmod.parse_origin(tag["origin"])
    if not scope.origin_authorized(ip):
        raise ZapRunError(f"tag {tag['name']} runs against origin {ip}, which is not an authorized origin IP "
                          f"of {t.name}; add it to the scope record's origin IPs")
    if port and port != scope.base_port:
        raise ZapRunError(f"the origin {tag['origin']} uses another port than the base URL; ZAP can only be "
                          "pointed at another IP (--add-host), not another port")
    return t.name, ip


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
    try:
        add_host = origin_host(db, t, scope)
    except (ValueError, tagmod.TagError) as e:
        raise ZapRunError(str(e)) from None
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


# ---- credentials hand-over -------------------------------------------------------------

def runtime_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR", "")
    root = Path(base) if base and Path(base).is_dir() else Path("/dev/shm")
    if not root.is_dir():
        raise ZapRunError("no RAM-backed folder for the credentials ($XDG_RUNTIME_DIR or /dev/shm)")
    d = root / "wstg2"
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _cred_path(job_id: int) -> Path:
    return runtime_dir() / f"zap-{job_id}.json"


def put_credentials(job_id: int, user: str = "", password: str = "", cookie: str = "") -> None:
    p = _cred_path(job_id)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"user": user, "password": password, "cookie": cookie}, f)


def take_credentials(job_id: int) -> dict | None:
    """Read and delete the credentials of a job (None when there are none)."""
    try:
        p = _cred_path(job_id)
        data = json.loads(p.read_text())
    except (OSError, ValueError, ZapRunError):
        return None
    finally:
        drop_credentials(job_id)
    return data


def drop_credentials(job_id: int) -> None:
    try:
        _cred_path(job_id).unlink(missing_ok=True)
    except (OSError, ZapRunError):
        pass


# ---- queueing --------------------------------------------------------------------------

def enqueue(cfg: Config, db: dbmod.Database, cat: catmod.Catalog, t: tmod.Target, actor: str, *,
            agree: bool, user: str = "", password: str = "", cookie: str = "",
            cookie_from_capture: bool = False) -> int:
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
        conn.execute("UPDATE jobs SET zap_config = ? WHERE id = ?", (ok["plan"]["id"], job_id))
        db.audit(conn, actor, "zap.run.enqueue", target=t.name, job=job_id, config=ok["plan"]["id"],
                 sha256=ok["plan"]["sha256"], image=cfg.zap_image, agree=True, session=source or None)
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
    return f"wstg-zap-{job_id}"


def _heap(memory: str) -> str:
    n, unit = int(memory[:-1]), memory[-1]
    mb = {"k": n / 1024, "m": n, "g": n * 1024}[unit]
    return f"-Xmx{max(256, int(mb * HEAP_SHARE))}m"


def proxy_args(proxy: str) -> tuple[list[str], list[str]]:
    """(docker args, zap.sh args) for an upstream proxy URL (WSTG_HTTP_PROXY)."""
    if not proxy:
        return [], []
    sp = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if sp.username or sp.password:
        raise ZapRunError("WSTG_HTTP_PROXY carries credentials; ZAP would get them on its command line. "
                          "Use a proxy without credentials for the ZAP run")
    host, port = sp.hostname or "", sp.port or 8080
    docker: list[str] = []
    if host in _LOOPBACK:
        host = "host.docker.internal"
        docker = ["--add-host", "host.docker.internal:host-gateway"]
    return docker, ["-config", "network.connection.httpProxy.enabled=true",
                    "-config", f"network.connection.httpProxy.host={host}",
                    "-config", f"network.connection.httpProxy.port={port}"]


def build_argv(cfg: Config, job_id: int, workdir: Path, add_host: tuple[str, str], *,
               kind: str) -> list[str]:
    d_proxy, z_proxy = proxy_args(cfg.http_proxy)
    argv = [DOCKER, "run", "--rm", "--name", container_name(job_id),
            "--memory", cfg.zap_memory, "--memory-swap", cfg.zap_memory,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{workdir}:{WORKDIR}:rw", "-e", f"HOME={WORKDIR}/.home"]
    if kind == "login":                                        # values come from the docker client's environment
        argv += ["-e", "ZAP_USER", "-e", "ZAP_PASS"]
    elif kind == "session":
        argv += ["-e", "ZAP_SESSION_COOKIE"]
    if add_host[0]:
        host, ip = add_host
        argv += ["--add-host", f"{host}:{ip}" if ":" not in ip else f"{host}=[{ip}]"]
    argv += d_proxy
    argv += [cfg.zap_image, "zap.sh", "-cmd", "-autorun", f"{WORKDIR}/plan.yaml", *z_proxy]
    return argv


# ---- running ---------------------------------------------------------------------------

def log_path(cfg: Config, t: tmod.Target, job_id: int) -> Path:
    return tmod.evidence_dir(cfg, t.name) / "_zap-run" / f"job-{job_id}.log"


def log_tail(cfg: Config, t: tmod.Target, job_id: int, lines: int = LOG_TAIL) -> str:
    p = log_path(cfg, t, job_id)
    try:
        with p.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 64 * 1024))
            return "\n".join(f.read().decode("utf-8", "replace").splitlines()[-lines:])
    except OSError:
        return ""


def _mask(line: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            line = line.replace(s, "********")
    return line


def _pump(stream, out_path: Path, secrets: list[str]) -> None:
    with out_path.open("a", encoding="utf-8") as out:
        for raw in iter(stream.readline, b""):
            out.write(_mask(raw.decode("utf-8", "replace"), secrets))
            out.flush()


def _docker(*args: str) -> None:
    exe = shutil.which(DOCKER) or DOCKER
    try:
        subprocess.run([exe, *args], capture_output=True, timeout=STOP_GRACE + 30, env=docker_env())
    except (OSError, subprocess.TimeoutExpired):
        pass


def stop_container(job_id: int) -> None:
    _docker("stop", "--time", str(STOP_GRACE), container_name(job_id))


def run_job(runner, job_id: int) -> str:
    """Worker entry for a mode='zap' job (runner.Runner.run_job dispatches here)."""
    from .runner import Outcome
    db, cfg = runner.db, runner.cfg
    job = db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    t = tmod.get(db, db.one("SELECT name FROM targets WHERE id = ?", (job["target_id"],))["name"])
    creds = take_credentials(job_id)          # read once and deleted, whatever happens next
    runner._set_item(job_id, 1, "running", started=True)
    try:
        out = _run(runner, job, t, creds)
    except Exception as e:                     # never leave the item running
        out = Outcome("failed", f"error: {e}")
    status = "cancelled" if out.status in ("cancelled", "stopped") else out.status
    runner._set_item(job_id, 1, status, message=out.message, version=out.version, exit_code=out.exit_code,
                     finished=True)
    final = "cancelled" if status == "cancelled" else "done"
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET status = ?, finished_at = ? WHERE id = ?", (final, dbmod.utcnow(), job_id))
        db.audit(conn, "worker", "job.finish", job=job_id, status=final)
    return final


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
        d_proxy, _ = proxy_args(cfg.http_proxy)
    except ZapRunError as e:
        return Outcome("refused", str(e))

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
    log.parent.mkdir(mode=0o700, exist_ok=True)
    log.write_text("")
    env = docker_env()
    secrets = []
    if kind == "login":
        env["ZAP_USER"], env["ZAP_PASS"] = creds["user"], creds["password"]
        secrets = [creds["password"], creds["user"]] if len(creds["user"]) >= 4 else [creds["password"]]
    elif kind == "session":
        env["ZAP_SESSION_COOKIE"] = creds["cookie"]
        secrets = [creds["cookie"]] + sorted({p.split("=", 1)[1].strip() for p in creds["cookie"].split(";")
                                              if "=" in p and len(p.split("=", 1)[1].strip()) >= 6}, key=len,
                                             reverse=True)
    exe = shutil.which(DOCKER, path=env["PATH"])
    if not exe:
        shutil.rmtree(tmp, ignore_errors=True)
        return Outcome("failed", "docker is not installed")

    started, t0 = dbmod.utcnow(), time.monotonic()
    message, cancelled, exit_code = "", False, None
    proc = subprocess.Popen([exe, *argv[1:]], cwd=tmp, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env=env, start_new_session=True)
    for k in ("ZAP_USER", "ZAP_PASS", "ZAP_SESSION_COOKIE"):
        env.pop(k, None)
    creds = None
    pump = threading.Thread(target=_pump, args=(proc.stdout, log, secrets), daemon=True)
    pump.start()
    stop_sent, killed = None, False
    next_beat = 0.0
    while True:
        try:
            exit_code = proc.wait(timeout=POLL_SECONDS)
            break
        except subprocess.TimeoutExpired:
            pass
        elapsed = time.monotonic() - t0
        if elapsed >= next_beat:
            next_beat = elapsed + 2
            state = runner._heartbeat(job_id, 1)
            if state in ("cancelling", "stop") and not stop_sent:
                cancelled, message = True, "stopped by a tester"
        if elapsed > cfg.zap_timeout and not stop_sent:
            message = f"timed out after {cfg.zap_timeout} s"
        if message and not stop_sent:
            stop_sent = time.monotonic()
            threading.Thread(target=stop_container, args=(job_id,), daemon=True).start()
        elif stop_sent and not killed and time.monotonic() - stop_sent > STOP_GRACE + 15:
            killed = True
            _docker("kill", container_name(job_id))
            proc.kill()
    pump.join(timeout=10)
    duration = round(time.monotonic() - t0, 1)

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
        message = f"no JSON report in {WORKDIR}/reports (exit code {exit_code}); check the plan's report job"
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
                                 "files": {"command.txt": {}}})
    if status != "complete":
        return Outcome("cancelled" if cancelled else "failed", message, v.version, exit_code)
    rep = zap_report.index_report(db, runner.cat, t, data, json_reports[-1].name, v.version, "worker",
                                  parsed=parsed, job=job_id)
    msg = f"{rep['instances']} alert instance(s); exit code {exit_code}"
    if rep["warnings"]:
        msg += "; " + "; ".join(rep["warnings"])
    return Outcome("complete", msg, v.version, exit_code)


def recover_containers(db: dbmod.Database, job_ids: list[int]) -> None:
    """Stop the containers of ZAP jobs whose worker is gone (runner.recover)."""
    for jid in job_ids:
        row = db.one("SELECT mode FROM jobs WHERE id = ?", (jid,))
        if row and row["mode"] == "zap":
            stop_container(jid)
            drop_credentials(jid)


def active(db: dbmod.Database, t: tmod.Target) -> dict | None:
    return db.one("SELECT * FROM jobs WHERE target_id = ? AND mode = 'zap' ORDER BY id DESC LIMIT 1", (t.id,))
