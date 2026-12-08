"""Start and stop a background `wstg-ssrf` probe from the web (Tools tab > SSRF probe,
WSTG-INPV-19 step 2).

Probing every URL/host input with the SSRF payload set is many active requests and, with
WSTG_PAUSE, can run a while, so it runs as a background process on the tool's host like the
other probe tools. The gopher/dict scheme probes and the out-of-band callback host are
opt-in. One run per target at a time.

State lives in `<evidence root>/<target>/_ssrf/`: state.json, ssrf.log, stop, added.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import db as dbmod
from . import evidence as evmod
from . import targets as tmod
from .capture_run import _alive, proxy_env
from .config import Config
from . import provenance

FOLDER = "_ssrf"
EVIDENCE = "ssrf-tests"
KILL_AFTER = 60


class SsrfRunError(Exception):
    pass


def folder(cfg: Config, t: tmod.Target) -> Path:
    return tmod.evidence_dir(cfg, t) / FOLDER


def _exe() -> list[str]:
    exe = Path(sys.executable).with_name("wstg-ssrf")
    return [str(exe)] if exe.is_file() else [sys.executable, "-m", "wstg.ssrf"]


def _ev_latest(cfg: Config, t: tmod.Target, eid: str) -> str | None:
    link = tmod.evidence_dir(cfg, t) / eid / "latest"
    return str(link.resolve()) if link.is_dir() else None


def _base_args(cfg: Config, t: tmod.Target, base_url: str, oob: str = "") -> list[str]:
    argv = _exe() + ["--base", base_url.rstrip("/") + "/"]
    katana = _ev_latest(cfg, t, "katana-crawl")
    har = _ev_latest(cfg, t, "har-browse")
    if katana:
        argv += ["--katana", katana]
    if har:
        argv += ["--har", har]
    arjun = _ev_latest(cfg, t, "hidden-params")
    if arjun:
        argv += ["--arjun", arjun]
    zap = _ev_latest(cfg, t, "zap-report")
    if zap:
        argv += ["--zap", zap]
    if oob:
        argv += ["--oob", oob]
    return argv


def command(cfg: Config, t: tmod.Target, base_url: str, requests: list[int], stop_file: Path,
            *, oob: str = "", schemes: bool = False) -> list[str]:
    argv = _base_args(cfg, t, base_url, oob) + ["--agree", "--stop-file", str(stop_file)]
    if schemes:
        argv.append("--agree-schemes")
    if requests:
        for n in requests:
            argv += ["--request", str(n)]
    else:
        argv.append("--all")
    if cfg.pause:
        argv += ["--pause", str(cfg.pause)]
    return argv


def candidates(cfg: Config, t: tmod.Target, base_url: str, oob: str = "") -> list[dict]:
    argv = _base_args(cfg, t, base_url, oob) + ["--list"]
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError) as e:
        raise SsrfRunError(str(e)) from e
    cands = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[0].isdigit():
            cands.append({"n": int(parts[0]), "method": parts[1], "template": parts[2], "param": parts[3]})
    return cands


def status(cfg: Config, t: tmod.Target) -> dict | None:
    d = folder(cfg, t)
    try:
        st = json.loads((d / "state.json").read_text())
    except (OSError, ValueError):
        return None
    st["running"] = _alive(int(st.get("pid") or 0)) if st.get("pid") else False
    stop = d / "stop"
    st["stop_request"] = stop.is_file()
    st["stop_age"] = time.time() - stop.stat().st_mtime if stop.is_file() else 0
    st["can_kill"] = st["running"] and st["stop_request"] and st["stop_age"] > KILL_AFTER
    try:
        lines = (d / "ssrf.log").read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    st["log"] = "\n".join(lines[-200:])
    st["elapsed"] = int(time.time() - st.get("started_ts", time.time()))
    st["finished"] = bool(not st["running"] and lines)
    st["added"] = (d / "added").is_file()
    return st


def mark_added(cfg: Config, t: tmod.Target) -> None:
    (folder(cfg, t) / "added").write_text(dbmod.utcnow())


def start(cfg: Config, t: tmod.Target, *, base_url: str, requests: list[int], actor: str,
          oob: str = "", schemes: bool = False, discard: bool = False, popen=subprocess.Popen) -> dict:
    cur = status(cfg, t)
    if cur and cur["running"]:
        raise SsrfRunError(f"an SSRF probe of {t.name} is already running")
    if cur and cur.get("finished") and not cur.get("added") and not discard:
        raise SsrfRunError(f"the previous result is not saved yet. Add it to {EVIDENCE} first, "
                           "or tick 'discard the previous result' to overwrite it.")
    d = folder(cfg, t)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    (d / "stop").unlink(missing_ok=True)
    (d / "added").unlink(missing_ok=True)
    log = d / "ssrf.log"
    argv = command(cfg, t, base_url, requests, d / "stop", oob=oob, schemes=schemes)
    label = ((f"{len(requests)} input(s)" if requests else "all inputs")
             + (" + schemes" if schemes else "") + (" + OOB" if oob else ""))
    with open(log, "w") as fh:
        fh.write(f"# started {dbmod.utcnow()} by {actor}: {label}\n")
        fh.flush()
        proc = popen(argv, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                     env=proxy_env(cfg), start_new_session=True, close_fds=True)
    st = {"pid": proc.pid, "inputs": provenance.from_argv(cfg, argv), "requests": requests, "oob": oob, "schemes": schemes,
          "label": label, "actor": actor, "base_url": base_url,
          "started": dbmod.utcnow(), "started_ts": time.time()}
    (d / "state.json").write_text(json.dumps(st))
    return st


def request_stop(cfg: Config, t: tmod.Target) -> None:
    cur = status(cfg, t)
    if not cur or not cur["running"]:
        raise SsrfRunError("no SSRF probe is running")
    (folder(cfg, t) / "stop").write_text("stop")


def kill(cfg: Config, t: tmod.Target) -> None:
    cur = status(cfg, t)
    if not cur or not cur["running"]:
        raise SsrfRunError("no SSRF probe is running")
    try:
        os.killpg(int(cur["pid"]), signal.SIGKILL)
    except ProcessLookupError:
        pass
    with open(folder(cfg, t) / "ssrf.log", "a") as fh:
        fh.write(f"# killed {dbmod.utcnow()}\n")


def result_text(cfg: Config, t: tmod.Target) -> str:
    st = status(cfg, t) or {}
    head = f"# wstg SSRF probe: {st.get('label', '')}\n"
    text = head + st.get("log", "") + "\n"
    room = evmod.MAX_TEXT_BYTES - 200
    return text if len(text.encode()) <= room else text[:room] + "\n... truncated\n"
