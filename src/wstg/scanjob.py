"""Shared plumbing of the scanners run in docker as worker jobs (ZAP now, Nuclei next).

What every scanner run needs, apart from its own plan and report:
- docker: a minimal client environment, whether the pinned image is pulled, `docker stop`
  then `docker kill`, the container name `wstg-<scanner>-<job>`;
- secrets hand-over: the credentials / session cookie typed when a run is started go to the
  worker through a one-time 0600 file in a RAM-backed folder ($XDG_RUNTIME_DIR/wstg2, else
  /dev/shm), read once and deleted, and reach the container only as environment variables
  of the docker client (`-e NAME` without a value), so no argv, log, row or evidence has them;
- the upstream proxy (WSTG_HTTP_PROXY) as a host/port a container can reach (loopback ->
  host.docker.internal), refused when it carries credentials;
- the live log `<evidence>/<target>/_<scanner>-run/job-N.log` (secret values masked) and its tail;
- the run loop: heartbeat, Stop/cancel and the time limit -> docker stop, then kill;
- the job's single item and final status (`finish`).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import db as dbmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config

DOCKER = "docker"
STOP_GRACE = 30            # seconds docker stop waits before it kills
POLL_SECONDS = 1.0
LOG_TAIL = 40
MASK = "********"
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class ScanJobError(Exception):
    pass


# ---- docker ----------------------------------------------------------------------------

def docker_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "DOCKER_HOST", "DOCKER_CONFIG",
                                                          "XDG_RUNTIME_DIR", "USER")}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return env


def image_present(image: str) -> tuple[bool, str]:
    exe = shutil.which(DOCKER)
    if not exe:
        return False, "docker is not installed"
    try:
        r = subprocess.run([exe, "image", "inspect", "--format", "{{.Id}}", image], capture_output=True,
                           text=True, timeout=30, env=docker_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"docker did not answer: {e}"
    if r.returncode != 0:
        err = (r.stderr or "").strip().splitlines()[-1:] or [""]
        if "permission denied" in err[0].lower():
            return False, "this user may not use docker (add it to the docker group, then log in again)"
        return False, f"image {image} is not pulled (scripts/setup-kali.sh pulls it)"
    return True, image


def container_name(scanner: str, job_id: int) -> str:
    return f"wstg-{scanner}-{job_id}"


def docker(*args: str) -> None:
    exe = shutil.which(DOCKER) or DOCKER
    try:
        subprocess.run([exe, *args], capture_output=True, timeout=STOP_GRACE + 30, env=docker_env())
    except (OSError, subprocess.TimeoutExpired):
        pass


def docker_out(*args: str) -> str | None:
    """stdout of a docker command; None when it failed."""
    exe = shutil.which(DOCKER) or DOCKER
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=60, env=docker_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def stop_container(scanner: str, job_id: int) -> None:
    docker("stop", "--time", str(STOP_GRACE), container_name(scanner, job_id))


def remove_container(scanner: str, job_id: int) -> None:
    docker("rm", "-f", container_name(scanner, job_id))


def oom_killed(scanner: str, job_id: int) -> bool:
    """Whether the kernel killed the (exited, not yet removed) container for going over its memory limit."""
    out = docker_out("inspect", "--format", "{{.State.OOMKilled}}", container_name(scanner, job_id))
    return (out or "").strip().lower() == "true"


def exit_reason(res: "RunResult", memory: str, setting: str) -> str:
    """Why a run that ended on its own failed, from its exit code ("" when nothing is known)."""
    if res.oom:
        return (f"out of memory: the container went over its {memory} limit and was killed (exit code "
                f"{res.exit_code}); raise {setting} (e.g. 8g, if the host has the RAM) or scan less in one run")
    if res.exit_code == 137:
        return ("killed with SIGKILL (exit code 137) from outside the container - most often the host ran out "
                "of memory; check `journalctl -k | grep -i oom` and the host's free memory")
    return ""


def add_host_args(add_host: tuple[str, str]) -> list[str]:
    """--add-host for an origin-direct tag: (fqdn, ip) -> the name resolves to that IP."""
    host, ip = add_host
    if not host:
        return []
    return ["--add-host", f"{host}:{ip}" if ":" not in ip else f"{host}=[{ip}]"]


def origin_host(db: dbmod.Database, t: tmod.Target, scope: tmod.Scope) -> tuple[str, str]:
    """(fqdn, ip) for --add-host when the selected tag runs origin-direct, else ("", "")."""
    tag = tagmod.selected(db, t)
    if not tag or not (tag.get("origin") or ""):
        return "", ""
    try:
        ip, port = tagmod.parse_origin(tag["origin"])
    except (ValueError, tagmod.TagError) as e:
        raise ScanJobError(str(e)) from None
    if not scope.origin_authorized(ip):
        raise ScanJobError(f"tag {tag['name']} runs against origin {ip}, which is not an authorized origin IP "
                           f"of {t.name}; add it to the scope record's origin IPs")
    if port and port != scope.base_port:
        raise ScanJobError(f"the origin {tag['origin']} uses another port than the base URL; a scanner can only be "
                           "pointed at another IP (--add-host), not another port")
    return t.name, ip


def proxy_endpoint(proxy: str) -> tuple[list[str], str, int]:
    """(docker args, host, port) of the upstream proxy as seen from a container; ([], "", 0) for none."""
    if not proxy:
        return [], "", 0
    sp = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if sp.username or sp.password:
        raise ScanJobError("WSTG_HTTP_PROXY carries credentials; the scanner would get them on its command line. "
                           "Use a proxy without credentials for scanner runs")
    host, port = sp.hostname or "", sp.port or 8080
    args: list[str] = []
    if host in _LOOPBACK:
        host = "host.docker.internal"
        args = ["--add-host", "host.docker.internal:host-gateway"]
    return args, host, port


# ---- secrets hand-over -----------------------------------------------------------------

def runtime_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR", "")
    root = Path(base) if base and Path(base).is_dir() else Path("/dev/shm")
    if not root.is_dir():
        raise ScanJobError("no RAM-backed folder for the credentials ($XDG_RUNTIME_DIR or /dev/shm)")
    d = root / "wstg2"
    d.mkdir(mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def secrets_path(scanner: str, job_id: int) -> Path:
    return runtime_dir() / f"{scanner}-{job_id}.json"


def put_secrets(scanner: str, job_id: int, data: dict) -> None:
    fd = os.open(secrets_path(scanner, job_id), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)


def take_secrets(scanner: str, job_id: int) -> dict | None:
    """Read and delete the secrets of a job (None when there are none)."""
    try:
        data = json.loads(secrets_path(scanner, job_id).read_text())
    except (OSError, ValueError, ScanJobError):
        return None
    finally:
        drop_secrets(scanner, job_id)
    return data


def drop_secrets(scanner: str, job_id: int) -> None:
    try:
        secrets_path(scanner, job_id).unlink(missing_ok=True)
    except (OSError, ScanJobError):
        pass


def cookie_secrets(cookie: str) -> list[str]:
    """What to mask for a Cookie header: the whole header and each value of 6+ characters."""
    vals = {p.split("=", 1)[1].strip() for p in cookie.split(";") if "=" in p}
    return [cookie] + sorted((v for v in vals if len(v) >= 6), key=len, reverse=True)


# ---- log -------------------------------------------------------------------------------

def log_path(cfg: Config, t: tmod.Target, scanner: str, job_id: int) -> Path:
    return tmod.evidence_dir(cfg, t.name) / f"_{scanner}-run" / f"job-{job_id}.log"


def log_tail(path: Path, lines: int = LOG_TAIL) -> str:
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 64 * 1024))
            return "\n".join(f.read().decode("utf-8", "replace").splitlines()[-lines:])
    except OSError:
        return ""


def mask(line: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            line = line.replace(s, MASK)
    return line


def _pump(stream, out_path: Path, secrets: list[str]) -> None:
    with out_path.open("a", encoding="utf-8") as out:
        for raw in iter(stream.readline, b""):
            out.write(mask(raw.decode("utf-8", "replace"), secrets))
            out.flush()


# ---- the run ---------------------------------------------------------------------------

@dataclass
class RunResult:
    exit_code: int | None
    message: str               # "" when it ended on its own; else why it was stopped
    cancelled: bool            # stopped by a tester
    started_at: str
    duration_s: float
    oom: bool = False          # killed by the container's memory limit


def run_container(runner, scanner: str, job_id: int, argv: list[str], *, cwd: Path, log: Path,
                  secret_env: dict[str, str], secrets: list[str], timeout: int, append: bool = False,
                  watch: tuple[int, object] | None = None) -> RunResult:
    """Run `docker run ...` (argv[0] == "docker") for a job: the secret values ride in the docker
    client's environment only; the output goes to `log` with them masked. Stop/cancel and the
    time limit stop the container (docker stop, then kill). The container is run without --rm so
    that, once it exited, whether the memory limit killed it can be read; it is removed then.
    append: add to the log (several containers of one job). watch: (seconds, fn) - fn() is called
    that often while the container runs; a non-empty answer stops it with that message (a ZAP
    session that expired)."""
    env = docker_env()
    exe = shutil.which(DOCKER, path=env["PATH"])
    if not exe:
        raise ScanJobError("docker is not installed")
    log.parent.mkdir(mode=0o700, exist_ok=True)
    if not append or not log.exists():
        log.write_text("")
    remove_container(scanner, job_id)          # a leftover of a crashed worker would block the name
    env.update(secret_env)
    started, t0 = dbmod.utcnow(), time.monotonic()
    message, cancelled, exit_code = "", False, None
    proc = subprocess.Popen([exe, *argv[1:]], cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env=env, start_new_session=True)
    for k in secret_env:
        env.pop(k, None)
    pump = threading.Thread(target=_pump, args=(proc.stdout, log, secrets), daemon=True)
    pump.start()
    stop_sent, killed, next_beat = None, False, 0.0
    next_watch = watch[0] if watch and watch[0] > 0 else None
    while True:
        try:
            exit_code = proc.wait(timeout=POLL_SECONDS)
            break
        except subprocess.TimeoutExpired:
            pass
        elapsed = time.monotonic() - t0
        if elapsed >= next_beat:
            next_beat = elapsed + 2
            if runner._heartbeat(job_id, 1) in ("cancelling", "stop") and not stop_sent:
                cancelled, message = True, "stopped by a tester"
        if elapsed > timeout and not stop_sent:
            message = f"timed out after {timeout} s"
        if next_watch is not None and elapsed >= next_watch and not stop_sent and not message:
            next_watch = elapsed + watch[0]
            message = watch[1]() or ""
        if message and not stop_sent:
            stop_sent = time.monotonic()
            threading.Thread(target=stop_container, args=(scanner, job_id), daemon=True).start()
        elif stop_sent and not killed and time.monotonic() - stop_sent > STOP_GRACE + 15:
            killed = True
            docker("kill", container_name(scanner, job_id))
            proc.kill()
    pump.join(timeout=10)
    oom = not message and exit_code not in (0, None) and oom_killed(scanner, job_id)
    remove_container(scanner, job_id)
    return RunResult(exit_code, message, cancelled, started, round(time.monotonic() - t0, 1), oom)


def run_single(runner, job_id: int, scanner: str, body) -> str:
    """Worker entry of a one-item scanner job: take the secrets (read once, deleted), mark the item
    running, call body(job, target, secrets) -> runner.Outcome, record the item and the job's end."""
    from .runner import Outcome
    db = runner.db
    job = db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    t = tmod.get(db, db.one("SELECT name FROM targets WHERE id = ?", (job["target_id"],))["name"])
    secrets = take_secrets(scanner, job_id)
    runner._set_item(job_id, 1, "running", started=True)
    try:
        out = body(job, t, secrets)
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


def latest_job(db: dbmod.Database, t: tmod.Target, mode: str) -> dict | None:
    return db.one("SELECT * FROM jobs WHERE target_id = ? AND mode = ? ORDER BY id DESC LIMIT 1", (t.id, mode))
