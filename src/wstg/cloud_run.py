"""Start and stop a background `wstg-cloud` cloud storage probe from the web (Tools tab >
Cloud storage probe, WSTG-CONF-11 step 4). The tester gives the storage URLs; only buckets
whose host the owner confirmed (named in the cloud-storage-ownership evidence) or that is in
the target's scope record are contacted. GET only, so it changes nothing and needs no
agreement. One run per target at a time.

State lives in `<evidence root>/<target>/_cloud/`: state.json, urls.txt, cloud.log, stop, added.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import cloudstore as cs
from . import db as dbmod
from . import evidence as evmod
from . import targets as tmod
from .capture_run import _alive, proxy_env
from .config import Config
from . import provenance

FOLDER = "_cloud"
EVIDENCE = "cloud-storage-tests"
OWNERSHIP = "cloud-storage-ownership"
KILL_AFTER = 60
MAX_URLS_BYTES = 256 * 1024


class CloudRunError(Exception):
    pass


def folder(cfg: Config, t: tmod.Target) -> Path:
    return tmod.evidence_dir(cfg, t) / FOLDER


def _exe() -> list[str]:
    exe = Path(sys.executable).with_name("wstg-cloud")
    return [str(exe)] if exe.is_file() else [sys.executable, "-m", "wstg.cloudstore"]


def ownership_text(store: evmod.Store, t: tmod.Target) -> str:
    """The text of the latest cloud-storage-ownership version (text items and .txt files)."""
    owner = tmod.evidence_owner(t, "fqdn")
    v = store.load(owner, OWNERSHIP) if owner else None
    if not v:
        return ""
    out = []
    for it in v.items:
        if it.type == "text" or (it.type == "file" and it.file.lower().endswith((".txt", ".csv", ".md"))):
            try:
                out.append((v.path / it.file).read_text(errors="replace"))
            except OSError:
                pass
    return "\n".join(out)


FOUND = "cloud-storage-urls"


def found(store: evmod.Store, t: tmod.Target) -> tuple[int | None, list[dict]]:
    """(version, buckets) of the latest cloud-storage-urls (storage found in the evidence)."""
    v = store.load(t.name, FOUND)
    if not v:
        return None, []
    try:
        doc = json.loads((v.path / "storage-found.json").read_text())
    except (OSError, ValueError):
        return v.version, []
    return v.version, list(doc.get("buckets") or [])


def ownership_record(urls: list[str], who: str, found_version: int | None) -> str:
    """The text of a cloud-storage-ownership version: who confirmed, then the URLs."""
    head = [f"# Confirmed by the owner: {who.strip()}"]
    if found_version:
        head.append(f"# Candidates from {FOUND} v{found_version}; others added by hand.")
    return "\n".join(head + urls) + "\n"


def confirmed_hosts(ownership: str) -> list[str]:
    """Storage hosts named in the owner's answer."""
    hosts = []
    for u in cs.read_urls(ownership):
        b = cs.parse(u)
        if b and b.host not in hosts:
            hosts.append(b.host)
    return hosts


def allowed_hosts(store: evmod.Store, scope: tmod.Scope, t: tmod.Target) -> list[str]:
    return confirmed_hosts(ownership_text(store, t)) + [h for h in scope.allowed_hosts if h]


def command(cfg: Config, urls_file: Path, allow: list[str], stop_file: Path) -> list[str]:
    argv = _exe() + ["--urls", str(urls_file)]
    for h in allow:
        argv += ["--allow-host", h]
    argv += ["--all", "--stop-file", str(stop_file)]
    if cfg.pause:
        argv += ["--pause", str(cfg.pause)]
    return argv


def plan(urls_text: str, allow: list[str]) -> dict:
    """What a run would do, without sending anything: buckets to probe, skipped ones."""
    urls = cs.read_urls(urls_text)
    buckets, other = cs.group(urls)
    ok = [b for b in buckets if any(tmod.host_matches(b.host, p) for p in allow)]
    refused = [b for b in buckets if b not in ok]
    return {"urls": urls, "ok": [b.label for b in ok], "refused": [b.label for b in refused],
            "other": sorted({urlsplit(u).hostname or u for u in other}),
            "signed": [cs.signed_line(u, i) for u in urls for i in [cs.signed_info(u)] if i]}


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
        lines = (d / "cloud.log").read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    st["log"] = "\n".join(lines[-300:])
    st["elapsed"] = int(time.time() - st.get("started_ts", time.time()))
    st["finished"] = bool(not st["running"] and lines)
    st["added"] = (d / "added").is_file()
    try:
        st["urls_text"] = (d / "urls.txt").read_text(errors="replace")
    except OSError:
        st["urls_text"] = ""
    return st


def mark_added(cfg: Config, t: tmod.Target) -> None:
    (folder(cfg, t) / "added").write_text(dbmod.utcnow())


def start(cfg: Config, t: tmod.Target, *, urls_text: str, allow: list[str], actor: str,
          discard: bool = False, popen=subprocess.Popen) -> dict:
    if len(urls_text.encode()) > MAX_URLS_BYTES:
        raise CloudRunError("the URL list is too long")
    p = plan(urls_text, allow)
    if not p["ok"]:
        raise CloudRunError("no bucket to probe: give storage URLs whose host the owner confirmed in "
                            f"{OWNERSHIP} (or that is in the scope record)")
    cur = status(cfg, t)
    if cur and cur["running"]:
        raise CloudRunError(f"a cloud storage probe of {t.name} is already running")
    if cur and cur.get("finished") and not cur.get("added") and not discard:
        raise CloudRunError(f"the previous result is not saved yet. Add it to {EVIDENCE} first, "
                            "or tick 'discard the previous result' to overwrite it.")
    d = folder(cfg, t)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    (d / "stop").unlink(missing_ok=True)
    (d / "added").unlink(missing_ok=True)
    urls_file = d / "urls.txt"
    urls_file.write_text(urls_text if urls_text.endswith("\n") else urls_text + "\n")
    label = f"{len(p['ok'])} bucket(s)"
    argv = command(cfg, urls_file, allow, d / "stop")
    with open(d / "cloud.log", "w") as fh:
        fh.write(f"# started {dbmod.utcnow()} by {actor}: {label}\n")
        fh.flush()
        proc = popen(argv, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                     env=proxy_env(cfg), start_new_session=True, close_fds=True)
    st = {"pid": proc.pid, "inputs": provenance.from_argv(cfg, argv), "label": label, "actor": actor,
          "started": dbmod.utcnow(), "started_ts": time.time()}
    (d / "state.json").write_text(json.dumps(st))
    return st


def request_stop(cfg: Config, t: tmod.Target) -> None:
    cur = status(cfg, t)
    if not cur or not cur["running"]:
        raise CloudRunError("no cloud storage probe is running")
    (folder(cfg, t) / "stop").write_text("stop")


def kill(cfg: Config, t: tmod.Target) -> None:
    cur = status(cfg, t)
    if not cur or not cur["running"]:
        raise CloudRunError("no cloud storage probe is running")
    try:
        os.killpg(int(cur["pid"]), signal.SIGKILL)
    except ProcessLookupError:
        pass
    with open(folder(cfg, t) / "cloud.log", "a") as fh:
        fh.write(f"# killed {dbmod.utcnow()}\n")


def result_text(cfg: Config, t: tmod.Target) -> str:
    st = status(cfg, t) or {}
    text = (f"# wstg cloud storage probe: {st.get('label', '')}\n" + st.get("log", "") + "\n"
            + "\n# URL list given (query strings removed: signatures are not kept)\n"
            + "".join(u.split("?", 1)[0] + "\n" for u in cs.read_urls(st.get("urls_text", ""))))
    room = evmod.MAX_TEXT_BYTES - 200
    return text if len(text.encode()) <= room else text[:room] + "\n... truncated\n"
