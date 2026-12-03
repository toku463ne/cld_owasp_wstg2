"""Build the agent evidence bundle in the background, started from the web.

Building the bundle (re-render every prompt, copy the evidence folders, zip it) can
take minutes, so the web app does not build it in the request. It starts
`wstg ai-bundle TARGET --out <zip>` as a detached process; the tester can keep working
and download the zip from the WSTG index once it is ready.

State lives in `<evidence root>/<target>/_ai/.bundle/`: state.json (pid, options, start
time) and bundle.log (the command's output). The finished zip is written atomically to
`<evidence root>/<target>/_ai/<target>-ai-bundle.zip`, so its presence means "ready".
One build per target at a time.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import ai_files
from . import db as dbmod
from . import targets as tmod
from .config import Config

STATE = ".bundle"

# A patch point for tests; the real value is subprocess.Popen. Patching this (not the global
# subprocess.Popen) keeps the bundle build's own subprocess use (grep/jq in analysis) intact.
_POPEN = subprocess.Popen


class BundleRunError(Exception):
    pass


def state_dir(cfg: Config, t: tmod.Target) -> Path:
    return ai_files.folder(cfg, t) / STATE


def zip_path(cfg: Config, t: tmod.Target) -> Path:
    return ai_files.folder(cfg, t) / f"{t.name}-ai-bundle.zip"


def _alive(pid: int) -> bool:
    try:
        os.waitpid(pid, os.WNOHANG)          # reap it when it is our finished child
    except OSError:
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:                                     # a zombie of another parent counts as finished
        return Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][:1] != "Z"
    except (OSError, IndexError):
        return True


def status(cfg: Config, t: tmod.Target) -> dict | None:
    """The last build of this target, or None if never built: its options plus
    running / ready / failed, the zip size and age, and the log tail."""
    d = state_dir(cfg, t)
    try:
        st = json.loads((d / "state.json").read_text())
    except (OSError, ValueError):
        st = None
    out = zip_path(cfg, t)
    ready = out.is_file() and out.stat().st_size > 0
    if st is None:
        return {"ready": True, "running": False, "failed": False, "size": out.stat().st_size,
                "built": out.stat().st_mtime, "log": ""} if ready else None
    running = _alive(int(st.get("pid") or 0)) if st.get("pid") else False
    # The build removes a stale zip before it starts, so a zip present while not running
    # (and at least as new as this run) means this run finished.
    fresh = ready and out.stat().st_mtime >= st.get("started_ts", 0) - 1
    st["running"] = running
    st["ready"] = (not running) and fresh
    st["failed"] = (not running) and not fresh
    st["size"] = out.stat().st_size if ready else 0
    st["built"] = out.stat().st_mtime if ready else 0
    st["elapsed"] = int(time.time() - st.get("started_ts", time.time()))
    try:
        st["log"] = "\n".join((d / "bundle.log").read_text(errors="replace").splitlines()[-40:])
    except OSError:
        st["log"] = ""
    return st


def command(t: tmod.Target, *, evidence: str, scrub: bool, out: Path, actor: str,
            anonymize: bool = False, batch: int = 5) -> list[str]:
    exe = Path(sys.executable).with_name("wstg")
    base = [str(exe)] if exe.is_file() else [sys.executable, "-m", "wstg.cli"]
    argv = base + ["ai-bundle", t.name, "--evidence", evidence, "--out", str(out),
                   "--batch", str(batch)]
    if scrub:
        argv.append("--scrub")
    if anonymize:                            # extra terms come from _ai/anon-extra.txt
        argv.append("--anonymize")
    return argv


def start(cfg: Config, t: tmod.Target, *, evidence: str, scrub: bool, actor: str,
          anonymize: bool = False, batch: int = 5, popen=None) -> dict:
    """Start the background build; refuses while one runs for this target. Removes any
    previous zip first, so its reappearance marks this build as finished."""
    if popen is None:
        popen = _POPEN
    cur = status(cfg, t)
    if cur and cur.get("running"):
        raise BundleRunError(f"a bundle build of {t.name} is already running")
    if evidence not in ai_files.EVIDENCE_FILTERS:
        raise BundleRunError("bad evidence filter")
    d = state_dir(cfg, t)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = zip_path(cfg, t)
    out.unlink(missing_ok=True)
    out.with_name(f".{out.name}.tmp").unlink(missing_ok=True)
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    log = d / "bundle.log"
    with open(log, "w") as fh:
        fh.write(f"# started {dbmod.utcnow()} by {actor}: evidence={evidence} scrub={scrub} anonymize={anonymize} batch={batch}\n")
        fh.flush()
        proc = popen(command(t, evidence=evidence, scrub=scrub, out=out, actor=actor,
                             anonymize=anonymize, batch=batch),
                     stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                     env=env, start_new_session=True, close_fds=True)
    st = {"pid": proc.pid, "evidence": evidence, "scrub": scrub, "anonymize": anonymize, "batch": batch, "actor": actor,
          "started": dbmod.utcnow(), "started_ts": time.time(), "out": str(out)}
    (d / "state.json").write_text(json.dumps(st))
    return st
