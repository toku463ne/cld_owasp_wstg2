"""Automatic evidence collection: plan, queue, run (worker), resume.

- A job collects the automatic evidence of one target, in catalog order.
  `light` mode skips `level: full` evidence (slow, heavy, noisy tools).
- Evidence that already has a complete version is skipped, so running the
  same mode again after an interruption continues where it stopped.
- Every command is rendered, then checked against the target's scope record
  (`targets.check_command`) right before it runs. Refused commands do not run.
- A command runs without a shell and without stdin, in a temp folder inside
  the evidence folder ({out}); stdout/stderr go to files there. Only an exit
  code in `ok_exit_codes` with every declared output file present makes a
  complete version; anything else is recorded as a failed version, which never
  becomes `latest` and is never a pass.
- WSTG_HTTP_PROXY: commands get http_proxy/https_proxy in a clean environment;
  tools that ignore those get their own proxy arguments (`proxy_args` in the
  catalog). The scope check runs on the command without them, so the proxy
  host is never mistaken for a contacted target. Credentials in the proxy URL
  are masked in the recorded command line.
- WSTG_DIRECT_SSH: evidence marked `direct` (tools that cannot use a proxy)
  runs on that jump host over SSH instead (see `Remote`).
- Evidence with `inputs` reads other evidence, automatic or manual ({ev:ID} in argv = that evidence's
  newest complete version folder, or a path that does not exist when it was never
  collected). A job orders it after its inputs, and collects it again when one of
  its inputs got a new version in the same job (its old version is then stale).
  Each version records the input versions it read (meta `inputs`), so an input
  updated later (a new har-browse capture, katana-crawl collected again) marks it
  stale (`stale_inputs`); a stale job (`enqueue_stale`, `wstg collect --stale`)
  collects those again, with what depends on them, and skips what is up to date.
- One worker process (`wstg worker`) runs jobs one at a time. It marks jobs left
  running by a dead worker as interrupted: on start and while idle. A job counts as
  dead only when its worker process on this host is gone or its heartbeat is older
  than WSTG_JOB_STALE_SECONDS, so `wstg collect --run` or a second worker never
  interrupts a live job (a long one such as session-timeout runs for hours).
"""

from __future__ import annotations

import io
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import catalog as catmod
from . import db as dbmod
from . import evidence as evmod
from . import resolve as resmod
from . import tags as tagmod
from . import targets as tmod
from .config import Config

MODES = ("light", "full", "active")         # plus "zap" / "nuclei": a scanner run (zap_run.py, nuclei_run.py)
ACTIVE = ("queued", "running", "cancelling")
POLL_SECONDS = 1.0
MAX_STDOUT_BYTES = 200 * 1024 * 1024


class RunError(Exception):
    pass


@dataclass
class Outcome:
    status: str             # complete | failed | refused | skipped | cancelled | stopped
    message: str = ""
    version: int | None = None
    exit_code: int | None = None


def proxy_values(proxy: str) -> tuple[dict[str, str], dict[str, str]]:
    """Placeholder values for proxy_args: (real, masked for the record)."""
    u = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if not u.hostname:
        raise RunError(f"WSTG_HTTP_PROXY is not a URL: {proxy!r}")
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    hostport = f"{host}:{u.port or (443 if u.scheme == 'https' else 80)}"
    real = {"proxy_url": proxy if "://" in proxy else "http://" + proxy, "proxy_hostport": hostport}
    masked = dict(real)
    if u.username or u.password:
        masked["proxy_url"] = f"{u.scheme}://***@{hostport}"
    return real, masked


RESUME_FOLDER = ".resume"
TMP_MAX_AGE = 24 * 3600                     # a temp folder older than this is removed even with a live pid
_TMP_OWNER_RE = re.compile(r"\.tmp-(\d+)-[0-9a-f]+$")


def _tmp_owner(name: str) -> int | None:
    """The pid of the process writing an evidence temp folder (Store.begin), None for an old name."""
    m = _TMP_OWNER_RE.match(name)
    return int(m.group(1)) if m else None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True                         # exists, owned by someone else
    try:                                    # a zombie has finished writing
        return Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][:1] != "Z"
    except (OSError, IndexError):
        return True


def build_argv(ev: catmod.Evidence, values: dict[str, str], proxy: str,
               pause: int = 0, ev_paths: dict[str, str] | None = None) -> tuple[list[str], list[str], list[str]]:
    """(argv to check against the scope, argv to run, argv to record).

    Optional argument groups ("{proxy_args}", "{pause_args}") are expanded when
    their setting is on and dropped otherwise. The scope check sees neither:
    the proxy host is not a target, and a pause adds no host.
    """
    base = [catmod.render(a, values, ev_paths) for a in ev.argv]
    checked = [a for a in base if a not in catmod.OPTIONAL_ARGS]
    real: dict[str, list[str]] = {}
    masked: dict[str, list[str]] = {}
    if proxy and ev.proxy_args:
        r, m = proxy_values(proxy)
        real[catmod.PROXY_ARGS] = [catmod.render(a, r) for a in ev.proxy_args]
        masked[catmod.PROXY_ARGS] = [catmod.render(a, m) for a in ev.proxy_args]
    if pause and ev.pause_args:
        args = [catmod.render(a, {"pause": str(pause)}) for a in ev.pause_args]
        real[catmod.PAUSE_ARGS] = masked[catmod.PAUSE_ARGS] = args

    def expand(groups: dict[str, list[str]]) -> list[str]:
        out: list[str] = []
        for a in base:
            if a in catmod.OPTIONAL_ARGS:
                out += groups.get(a, [])
            else:
                out.append(a)
        return out
    return checked, expand(real), expand(masked)


def plan(cat: catmod.Catalog, target: tmod.Target, mode: str) -> list[catmod.Evidence]:
    if mode not in MODES:
        raise RunError(f"mode must be one of {', '.join(MODES)}")
    autos = [e for e in cat.evidence.values()
             if e.kind == "auto" and e.target_type == target.type and not e.after_capture]
    if mode == "active":
        # The "Active probes" tier: every self-driving active probe (level active), run
        # together once the owner has agreed the test window. These send active payloads and
        # may change the target, so they are never part of a Light/Full recon sweep.
        evs = [e for e in autos if e.level == "active"]
    else:
        # A Light/Full run is the read-only reconnaissance phase: it leaves out the active
        # probes (level active) and anything that may change the target (mutating); those run
        # in the Active probes tier with the owner's agreement, never unattended here.
        evs = [e for e in autos if e.level != "active" and not e.mutating]
        if mode == "light":
            evs = [e for e in evs if e.level == "light"]
    # Shortest expected run first so quick evidence finishes early and the long,
    # heavy collections (ffuf, port scans) run last in the background. Evidence
    # with no `est` falls back to a rough default (heavy = slow, otherwise quick);
    # evidence that reads other evidence (inputs) still comes after those inputs.
    evs = sorted(evs, key=est_seconds)
    return catmod.order_by_inputs(evs, cat.evidence)


def capture_status(cfg: Config, target: tmod.Target, ev: catmod.Evidence) -> tuple[bool, str]:
    """(ready, note) for evidence with `after_capture`: whether the manual capture evidence
    it reads (har-browse, har-logout, har-timeout) holds the capture it needs."""
    from . import har as harmod
    from . import session as se
    kind = ev.after_capture
    if not kind:
        return True, ""
    eid, role = catmod.CAPTURE_KINDS[kind]
    how = f"uv run wstg capture {target.name} --role {role}"
    items = tmod.evidence_dir(cfg, target.name) / eid / "latest" / "items"
    roles = [harmod._role(p.name) for p in sorted(items.glob("*.har"))] if items.is_dir() else []
    if kind == "login":
        ok = [r for r in roles if not harmod._ANON_ROLE_RE.match(r) and not se.DEDICATED_ROLE_RE.match(r)]
        need = "a logged-in capture in har-browse (log in during the walk, do not log out)"
    elif kind == "logout":
        ok = roles
        need = "a logout capture in har-logout (log in, open one page, log out)"
    else:
        ok = [r for r in roles if not r.lower().startswith("timeout-active")]
        need = "a timeout capture in har-timeout (log in, open one page, do not log out; collect right after)"
    if ok:
        return True, f"ready: {eid} has the {', '.join(sorted(set(ok)))} capture"
    return False, f"waiting for {need}: run `{how}`"


def est_seconds(ev: catmod.Evidence) -> int:
    """Rough expected run time used only to order a collection shortest-first."""
    if ev.est:
        return ev.est
    return 1800 if ev.heavy else 60


def fqdn_target_urls(db: dbmod.Database, target: tmod.Target) -> tuple[list[str], list[str]]:
    """(base URLs, notes) of the registered FQDN targets of a domain target that their
    own scope record lets a command contact now. Targets whose scope record is not
    valid, or whose base URL is outside it, are left out with a note."""
    urls, notes = [], []
    for t in tmod.list_all(db):
        if t.type != "fqdn" or t.parent_name != target.name:
            continue
        scope = tmod.get_scope(db, t)
        url = (scope.base_url or f"https://{t.name}").rstrip("/") + "/"
        try:
            tmod.check_command(t, scope, [url], passive=False)
        except tmod.ScopeError as e:
            notes.append(f"{t.name}: not contacted ({e})")
            continue
        urls.append(url)
    return urls, notes


def input_paths(cfg: Config, target: tmod.Target, ev: catmod.Evidence, cat: catmod.Catalog,
                *, store: "evmod.Store | None" = None, inputs_from: str = "") -> dict[str, str]:
    """{input id: folder of its newest complete version} for {ev:ID} in argv. An input
    never collected maps to its (missing) `latest` path, so the command can tell.

    `inputs_from` (with `store`): resolve the inputs from the newest complete version
    carrying that tag on each input's owner target, instead of the owner's selected-tag
    `latest`. This is the "known attack surface" run - an active probe under one condition
    (e.g. cf-on) reading the reconnaissance collected under another (cf-off). An owner with
    no version of that tag gives a missing path, as an uncollected input does."""
    out = {}
    for i in ev.inputs:
        src = cat.evidence.get(i)
        owner = tmod.evidence_owner(target, src.target_type) if src else None
        if not owner:
            out[i] = f"/nonexistent/{i}"
            continue
        if inputs_from and store is not None:
            ot = tmod.get(store.db, owner)
            d = store.tag_latest_dir(ot, i, inputs_from) if ot else None
            out[i] = str(d) if d else f"/nonexistent/{i}"
            continue
        link = tmod.evidence_dir(cfg, owner) / i / "latest"
        out[i] = os.path.realpath(link) if link.is_dir() else str(link)
    return out


_VERSION_DIR_RE = re.compile(r"v(\d{4,})")


def recorded_inputs(target: tmod.Target, ev: catmod.Evidence, cat: catmod.Catalog,
                    ev_paths: dict[str, str]) -> dict[str, dict]:
    """{input id: {owner, version}} of the input versions a collection reads (meta `inputs`).
    An input not collected at that time is left out."""
    out = {}
    for i in ev.inputs:
        src = cat.evidence.get(i)
        owner = tmod.evidence_owner(target, src.target_type) if src else None
        m = _VERSION_DIR_RE.fullmatch(Path(ev_paths.get(i, "")).name)
        if owner and m and Path(ev_paths[i]).is_dir():
            out[i] = {"owner": owner, "version": int(m.group(1))}
    return out


def stale_inputs(store: evmod.Store, cat: catmod.Catalog, target: tmod.Target, ev: catmod.Evidence,
                 version: evmod.Version | None = None) -> list[str]:
    """The inputs of `ev` that have a newer complete version than the one its newest
    complete version (or `version`) read. A version from before input versions were
    recorded is compared by date. An input that is not collected now is never newer."""
    v = version or store.load(target.name, ev.id)
    if v is None or not ev.inputs:
        return []
    rec = v.meta.get("inputs")
    out = []
    for i in ev.inputs:
        src = cat.evidence.get(i)
        owner = tmod.evidence_owner(target, src.target_type) if src else None
        cur = store.load(owner, i) if owner else None
        if cur is None:
            continue
        if isinstance(rec, dict):
            r = rec.get(i) or {}
            if r.get("version") != cur.version or r.get("owner") != owner:
                out.append(i)
        elif cur.created_at > v.created_at:
            out.append(i)
    return out


def dependents(evidence: dict[str, catmod.Evidence], roots) -> set[str]:
    """Every evidence that reads one of `roots`, directly or through other evidence."""
    out: set[str] = set()
    todo = set(roots)
    while todo:
        new = {e.id for e in evidence.values() if set(e.inputs) & todo and e.id not in out}
        out |= new
        todo = new
    return out


def stale_plan(cat: catmod.Catalog, store: evmod.Store, cfg: Config, target: tmod.Target, mode: str = "full",
               *, from_ids=(), agreed: bool = False) -> tuple[list[catmod.Evidence], list[str]]:
    """(evidence to collect again, notes on what is left out) for a stale job: every
    collected automatic evidence with a newer input, plus what reads one of those (it
    goes stale once its input is collected again). `from_ids` keeps only what depends on
    them (har-browse after a new capture). Light mode keeps light-level evidence only.
    Mutating evidence needs `agreed`; after-capture evidence needs its capture."""
    if mode not in MODES:
        raise RunError(f"mode must be one of {', '.join(MODES)}")
    evs = [e for e in cat.evidence.values()
           if e.kind == "auto" and e.target_type == target.type and e.inputs]
    if from_ids:
        keep = dependents(cat.evidence, from_ids)
        evs = [e for e in evs if e.id in keep]
    if mode == "light":
        evs = [e for e in evs if e.level == "light"]
    picked: list[catmod.Evidence] = []
    ids: set[str] = set()
    notes: list[str] = []
    for e in catmod.order_by_inputs(sorted(evs, key=est_seconds), cat.evidence):
        if store.load(target.name, e.id) is None:
            continue                  # never collected: the Light/Full run (or its own button) collects it
        why = stale_inputs(store, cat, target, e)
        if not why and not set(e.inputs) & ids:
            continue
        if (e.mutating or e.level == "active") and not agreed:
            why = "may change the target" if e.mutating else "is an active probe"
            notes.append(f"{e.id} is stale but {why}: collect it with the owner's agreement")
            continue
        if e.after_capture:
            ready, note = capture_status(cfg, target, e)
            if not ready:
                notes.append(f"{e.id} is stale but {note}")
                continue
        picked.append(e)
        ids.add(e.id)
    return picked, notes


def active_job(db: dbmod.Database, target: tmod.Target) -> dict | None:
    return db.one(f"SELECT * FROM jobs WHERE target_id = ? AND status IN ({','.join('?' * len(ACTIVE))})"
                  " ORDER BY id DESC", (target.id, *ACTIVE))


def last_job(db: dbmod.Database, target: tmod.Target) -> dict | None:
    return db.one("SELECT * FROM jobs WHERE target_id = ? ORDER BY id DESC", (target.id,))


def last_attempt(db: dbmod.Database, target: tmod.Target, evidence_id: str) -> dict | None:
    """The most recent job item for one evidence of a target that ran (or was refused),
    among the jobs queued under the target's selected tag."""
    return db.one(
        "SELECT i.*, j.mode FROM job_items i JOIN jobs j ON j.id = i.job_id"
        " WHERE j.target_id = ? AND j.tag = ? AND i.evidence_id = ?"
        " AND i.status IN ('complete', 'failed', 'refused', 'cancelled')"
        " ORDER BY i.job_id DESC LIMIT 1", (target.id, tagmod.selected_name(db, target), evidence_id))


def latest_item(db: dbmod.Database, target: tmod.Target, evidence_id: str) -> dict | None:
    """The newest job item for one evidence of a target, whatever its status
    (pending and running included), with its job's status, among the jobs queued
    under the target's selected tag."""
    return db.one(
        "SELECT i.*, j.status AS job_status FROM job_items i JOIN jobs j ON j.id = i.job_id"
        " WHERE j.target_id = ? AND j.tag = ? AND i.evidence_id = ? ORDER BY i.job_id DESC LIMIT 1",
        (target.id, tagmod.selected_name(db, target), evidence_id))


def job_items(db: dbmod.Database, job_id: int) -> list[dict]:
    return db.query("SELECT * FROM job_items WHERE job_id = ? ORDER BY seq", (job_id,))


def enqueue(db: dbmod.Database, cat: catmod.Catalog, target: tmod.Target, mode: str, actor: str, *,
            evidence_id: str = "", force: bool = False, agreed: bool = False, inputs_from: str = "",
            cfg: Config | None = None) -> int:
    """Queue a collection job: every automatic evidence of the mode, or with `evidence_id`
    that one only (mode = its level). Light/Full are read-only reconnaissance; the `active`
    mode is the Active probes tier (every self-driving active probe, run together). `force`
    collects again even when a complete version exists (a new version is added; older ones are
    kept) - with `evidence_id` that one, otherwise every evidence of the mode (used to re-run a
    whole tier after a tool change). `agreed` confirms the owner's agreement, required for the
    `active` mode and for any `mutating` or active-level evidence; those are never part of a
    Light/Full run."""
    problems = tmod.scope_problems(tmod.get_scope(db, target))
    if problems:
        raise RunError(f"set the scope record of {target.name} first: {'; '.join(problems)}")
    if evidence_id:
        ev = cat.evidence.get(evidence_id)
        if not ev or ev.kind != "auto" or ev.target_type != target.type:
            raise RunError(f"{evidence_id} is not automatic evidence of {target.type} targets")
        evs, mode = [ev], ev.level or "light"
        if (ev.mutating or ev.level == "active") and not agreed:
            why = "may change the target" if ev.mutating else "is an active probe"
            raise RunError(f"{evidence_id} {why} ({ev.load_note.strip() or 'needs agreement'}); "
                           "collect it only with the owner's agreement")
        if ev.after_capture and cfg is not None:
            ready, note = capture_status(cfg, target, ev)
            if not ready:
                raise RunError(f"{evidence_id} is {note}, then collect it")
    else:
        if mode == "active" and not agreed:
            raise RunError("the Active probes run sends active payloads; collect it only with the owner's agreement")
        evs = plan(cat, target, mode)
    if not evs:
        raise RunError(f"no automatic evidence for {target.type} targets in {mode} mode")
    if inputs_from:
        from . import tags as _tagmod
        if not _tagmod.get(db, target, inputs_from):
            raise RunError(f"{target.name} has no tag {inputs_from!r} to read inputs from")
        if mode != "active" and not evidence_id:
            raise RunError("--inputs-from is for the Active probes run (the probes read the recon evidence); "
                           "a recon run collects its own inputs")
    return _insert_job(db, target, mode, actor, evs, evidence_id=evidence_id, force=force, inputs_from=inputs_from)


def enqueue_stale(db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store, cfg: Config,
                  target: tmod.Target, mode: str, actor: str, *, from_ids=(),
                  agreed: bool = False) -> tuple[int, list[catmod.Evidence], list[str]]:
    """Queue a stale job (see `stale_plan`): (job id, its evidence, notes on what is left out)."""
    problems = tmod.scope_problems(tmod.get_scope(db, target))
    if problems:
        raise RunError(f"set the scope record of {target.name} first: {'; '.join(problems)}")
    for i in from_ids:
        if i not in cat.evidence:
            raise RunError(f"{i} is not in the catalog")
    evs, notes = stale_plan(cat, store, cfg, target, mode, from_ids=from_ids, agreed=agreed)
    if not evs:
        raise RunError("no stale evidence to collect again" + (f" ({'; '.join(notes)})" if notes else ""))
    return _insert_job(db, target, mode, actor, evs, stale=True), evs, notes


def _insert_job(db: dbmod.Database, target: tmod.Target, mode: str, actor: str, evs: list[catmod.Evidence],
                *, evidence_id: str = "", force: bool = False, stale: bool = False, inputs_from: str = "") -> int:
    with db.tx() as conn:
        busy = conn.execute(
            f"SELECT id FROM jobs WHERE target_id = ? AND status IN ({','.join('?' * len(ACTIVE))})",
            (target.id, *ACTIVE)).fetchone()
        if busy:
            raise RunError(f"job {busy[0]} for {target.name} is still active")
        # The tag selected now: it cannot be switched while the job is active, so every
        # version the job stores carries it.
        tag = conn.execute("SELECT g.name, g.origin FROM selected_tags s JOIN tags g ON g.id = s.tag_id"
                           " WHERE s.target_id = ?", (target.id,)).fetchone()
        cur = conn.execute("INSERT INTO jobs (target_id, mode, status, created_at, created_by, evidence_id, force,"
                           " stale, tag, inputs_from, resolve) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           (target.id, mode, "queued", dbmod.utcnow(), actor, evidence_id, int(force), int(stale),
                            tag[0] if tag else "", inputs_from, (tag[1] if tag else "") or ""))
        job_id = cur.lastrowid
        conn.executemany("INSERT INTO job_items (job_id, seq, evidence_id, status) VALUES (?,?,?,'pending')",
                         [(job_id, i, e.id) for i, e in enumerate(evs, 1)])
        db.audit(conn, actor, "job.enqueue", target=target.name, job=job_id, mode=mode, items=len(evs),
                 tag=tag[0] if tag else None, origin=(tag[1] if tag else "") or None, inputs_from=inputs_from or None,
                 evidence=evidence_id or None, force=force or None, stale=stale or None)
    return job_id


def cancel(db: dbmod.Database, job_id: int, actor: str) -> None:
    with db.tx() as conn:
        conn.execute("UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE id = ? AND status = 'queued'",
                     (dbmod.utcnow(), job_id))
        conn.execute("UPDATE jobs SET status = 'cancelling' WHERE id = ? AND status = 'running'", (job_id,))
        conn.execute("UPDATE job_items SET status = 'cancelled' WHERE job_id = ? AND status = 'pending'"
                     " AND (SELECT status FROM jobs WHERE id = ?) = 'cancelled'", (job_id, job_id))
        db.audit(conn, actor, "job.cancel", job=job_id)


def stop_item(db: dbmod.Database, job_id: int, seq: int, actor: str) -> bool:
    """Ask the worker to stop the running item `seq` only; the job goes on with
    the next item. The stopped item is recorded as cancelled (never complete), so
    the next Collect runs it again. Returns False when the item is not running."""
    with db.tx() as conn:
        cur = conn.execute(
            "UPDATE jobs SET stop_seq = ? WHERE id = ? AND status = 'running'"
            " AND EXISTS (SELECT 1 FROM job_items WHERE job_id = ? AND seq = ? AND status = 'running')",
            (seq, job_id, job_id, seq))
        if cur.rowcount:
            db.audit(conn, actor, "job.stop_item", job=job_id, seq=seq)
        return bool(cur.rowcount)


# --------------------------------------------------------------------------
# Running


class Runner:
    def __init__(self, cfg: Config, db: dbmod.Database, cat: catmod.Catalog, store: evmod.Store):
        self.cfg, self.db, self.cat, self.store = cfg, db, cat, store
        self.worker = f"{socket.gethostname()}:{os.getpid()}"

    def env(self, resolve: str = "") -> dict[str, str]:
        env = {k: v for k, v in os.environ.items()
               if k in ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "USER", "TMPDIR", "SSH_AUTH_SOCK")}
        env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
        # This project's console scripts (wstg-dns) live next to the interpreter.
        env["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), env["PATH"]])
        env.setdefault("LANG", "C.UTF-8")
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"):
            env.pop(k, None)
        if self.cfg.http_proxy:
            for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env[k] = self.cfg.http_proxy
        # Origin-direct run: the Python tools resolve the host name to this IP (see resolve.py).
        if resolve:
            env[resmod.ENV] = resolve
        return env

    def origin_resolve(self, target: tmod.Target, scope: tmod.Scope) -> str:
        """The WSTG_RESOLVE override for the target's selected tag, or '' - the origin
        IP the run connects to, with the host name and TLS SNI left as the FQDN.
        Raises ScopeError when the tag's origin IP is not authorized in the scope."""
        tag = tagmod.selected(self.db, target)
        if not tag or not (tag.get("origin") or ""):
            return ""
        ip, port = tagmod.parse_origin(tag["origin"])
        if not scope.origin_authorized(ip):
            raise tmod.ScopeError(
                f"tag {tag['name']} runs against origin {ip}, which is not an authorized origin IP "
                f"of {target.name}; add it to the scope record's origin IPs")
        return resmod.entry(target.name, port or scope.base_port, ip)

    def _heartbeat(self, job_id: int, seq: int | None = None) -> str:
        """Update the heartbeat; return the job status (to notice cancelling), or
        "stop" when the tester asked to stop item `seq`."""
        with self.db.tx() as conn:
            conn.execute("UPDATE jobs SET heartbeat_at = ? WHERE id = ?", (dbmod.utcnow(), job_id))
            status, stop_seq = conn.execute("SELECT status, stop_seq FROM jobs WHERE id = ?",
                                            (job_id,)).fetchone()
            if status == "running" and seq is not None and stop_seq == seq:
                return "stop"
            return status

    def collect(self, target: tmod.Target, ev: catmod.Evidence, *, job_id: int | None = None,
                seq: int | None = None, actor: str = "worker", inputs_from: str = "") -> Outcome:
        """Run one evidence command and store the result (complete or failed).

        Evidence marked `direct` runs on the jump host (WSTG_DIRECT_SSH) when one
        is configured: the command runs over SSH in a temporary folder there, its
        stdout/stderr stream back, and the files it wrote are copied back with tar.
        """
        scope = tmod.get_scope(self.db, target)
        values = tmod.placeholder_values(self.cfg, target, scope)
        tmp = self.store.begin(target, ev.id)
        values["out"] = str(tmp)
        # {resume}: kept between runs (not a version, not a .tmp- folder), so a resumable
        # tool (wstg-ffuf-run) goes on from where a stopped run left off; removed once complete.
        resume = self.store.folder(target.name, ev.id) / RESUME_FOLDER
        if any("{resume}" in a for a in ev.argv):
            resume.mkdir(mode=0o700, exist_ok=True)
            values["resume"] = str(resume)
        limit = catmod.paused_timeout(ev, self.cfg.pause)
        via = self.cfg.direct_ssh if ev.direct else ""
        proxy = "" if via else self.cfg.http_proxy   # the jump host connects directly
        # Origin-direct run: resolve the host name to the selected tag's origin IP. Only for
        # a local run that contacts the target (a jump-host or passive command is unaffected).
        try:
            resolve = "" if (via or ev.passive or ev.fqdn_targets) else self.origin_resolve(target, scope)
        except tmod.ScopeError as e:
            shutil.rmtree(tmp, ignore_errors=True)
            return Outcome("refused", str(e))
        job_env = self.env(resolve=resolve)
        ev_paths = input_paths(self.cfg, target, ev, self.cat, store=self.store, inputs_from=inputs_from)
        try:
            argv, run_argv, rec_argv = build_argv(ev, values, proxy, self.cfg.pause, ev_paths)
        except RunError as e:
            shutil.rmtree(tmp, ignore_errors=True)
            return Outcome("failed", str(e))
        child_args: list[str] = []
        if ev.fqdn_targets:
            # Each URL was checked against its own FQDN target's scope record; the
            # rest of the command contacts nothing, so it gets the passive check.
            urls, notes = fqdn_target_urls(self.db, target)
            child_args = [x for u in urls for x in ("--url", u)] + [x for n in notes for x in ("--note", n)]

        def expand(a: list[str]) -> list[str]:
            return [y for x in a for y in (child_args if x == catmod.FQDN_TARGET_URLS else [x])]
        argv, run_argv, rec_argv = expand(argv), expand(run_argv), expand(rec_argv)
        checked = [a for a in argv if a not in child_args] if ev.fqdn_targets else argv
        leftover = [a for a in argv if catmod.PLACEHOLDER_RE.search(a) or catmod.EV_REF_RE.search(a)]
        try:
            if leftover:
                raise tmod.ScopeError(f"unfilled placeholder in {leftover[0]!r}")
            tmod.check_command(target, scope, checked, passive=ev.passive or ev.fqdn_targets)
        except tmod.ScopeError as e:
            shutil.rmtree(tmp, ignore_errors=True)
            return Outcome("refused", str(e))

        remote = None
        if via:
            remote = Remote(via, job_env)
            try:
                rdir = remote.prepare(argv[0])
            except RunError as e:
                shutil.rmtree(tmp, ignore_errors=True)
                return Outcome("failed", str(e))
            values["out"] = rdir
            _, run_argv, rec_argv = build_argv(ev, values, "", self.cfg.pause, ev_paths)
            popen_argv = remote.command(rdir, run_argv, limit)
            tool = f"{via}:{argv[0]}"
        else:
            tool = shutil.which(argv[0], path=job_env["PATH"])
            if not tool:
                shutil.rmtree(tmp, ignore_errors=True)
                return Outcome("failed", f"tool not installed: {argv[0]}")
            popen_argv = [tool, *run_argv[1:]]

        started = dbmod.utcnow()
        t0 = time.monotonic()
        exit_code, message, cancelled, stopped = None, "", False, False
        with open(tmp / "stdout.txt", "wb") as out, open(tmp / "stderr.txt", "wb") as err:
            try:
                proc = subprocess.Popen(popen_argv, cwd=tmp, stdin=subprocess.DEVNULL, stdout=out,
                                        stderr=err, env=job_env, start_new_session=True)
            except OSError as e:
                shutil.rmtree(tmp, ignore_errors=True)
                if remote:
                    remote.cleanup(rdir)
                return Outcome("failed", f"cannot start {popen_argv[0]}: {e}")
            next_beat = 0.0
            while True:
                try:
                    exit_code = proc.wait(timeout=POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    pass
                elapsed = time.monotonic() - t0
                if job_id and elapsed >= next_beat:
                    next_beat = elapsed + 2
                    state = self._heartbeat(job_id, seq)
                    if state == "cancelling":
                        cancelled, message = True, "cancelled while running"
                    elif state == "stop":
                        stopped, message = True, "stopped by a tester; the job went on with the next item"
                if elapsed > limit:
                    message = f"timed out after {limit} s"
                if cancelled or message or (tmp / "stdout.txt").stat().st_size > MAX_STDOUT_BYTES:
                    message = message or "stdout larger than 200 MB"
                    if remote:
                        remote.stop(rdir)
                    _kill(proc)
                    exit_code = proc.wait()
                    break
        if remote:
            if not message and exit_code == 255:
                message = f"ssh to {via} failed (exit 255; see stderr.txt)"
            elif not message and exit_code == 124:
                message = f"timed out after {limit} s on {via}"
            try:
                remote.fetch(rdir, tmp)
            except RunError as e:
                message = message or str(e)
            remote.cleanup(rdir)
        duration = round(time.monotonic() - t0, 1)

        items = [evmod.Item("text", "stdout.txt", "", 0, caption="stdout", mime="text/plain")]
        if (tmp / "stderr.txt").stat().st_size:
            items.append(evmod.Item("text", "stderr.txt", "", 0, caption="stderr", mime="text/plain"))
        else:
            (tmp / "stderr.txt").unlink()
        missing = []
        for rel in ev.files:
            p = tmp / rel
            if p.is_dir():
                for f in sorted(x for x in p.rglob("*") if x.is_file() and not x.is_symlink()):
                    items.append(evmod.Item("file", str(f.relative_to(tmp)), "", 0, name=f.name))
            elif p.is_file() and not p.is_symlink():
                items.append(evmod.Item("file", rel, "", 0, name=p.name))
            else:
                missing.append(rel)
        if not message:
            if exit_code not in ev.ok_exit_codes:
                message = f"exit code {exit_code}"
            elif missing:
                message = f"missing output: {', '.join(missing)}"
            elif ev.incomplete_if:
                message = _stopped_early(ev, tmp)
        if message and not (cancelled or stopped) and ev.direct and not via and self.cfg.http_proxy:
            message += (f" ({argv[0]} cannot use WSTG_HTTP_PROXY; it needs a direct connection to the target,"
                        " or set WSTG_DIRECT_SSH to run it on a jump host)")
        status = "failed" if message else "complete"
        cmd_line = " ".join(rec_argv)
        if via:
            cmd_line = f"[on {via}] {cmd_line}"
        (tmp / "command.txt").write_text(cmd_line + "\n")
        v = self.store.commit(
            target, ev.id, tmp, source="auto", actor=actor, status=status,
            summary=("collected" if status == "complete" else f"failed: {message}"), items=items,
            extra_meta={"argv": rec_argv, "exit_code": exit_code, "started_at": started, "duration_s": duration,
                        "tool": tool, "job_id": job_id, "proxy": bool(proxy), "via": via,
                        "pause": self.cfg.pause if ev.pause_args else 0,
                        "message": message, "files": {"command.txt": {}},
                        "inputs_from": inputs_from or None, "resolve": resolve or None,
                        "inputs": recorded_inputs(target, ev, self.cat, ev_paths)})
        if status == "complete" and "resume" in values:
            shutil.rmtree(resume, ignore_errors=True)
        if cancelled:
            return Outcome("cancelled", message, v.version, exit_code)
        if stopped:
            return Outcome("stopped", message, v.version, exit_code)
        return Outcome(status, message, v.version, exit_code)

    def run_job(self, job_id: int) -> str:
        job = self.db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
        if job["mode"] == "zap":                    # the approved ZAP plan, in docker
            from . import zap_run
            return zap_run.run_job(self, job_id)
        if job["mode"] == "nuclei":                 # the approved Nuclei plan, in docker
            from . import nuclei_run
            return nuclei_run.run_job(self, job_id)
        target = tmod.get(self.db, self.db.one("SELECT name FROM targets WHERE id = ?", (job["target_id"],))["name"])
        final = "done"
        fresh: set[str] = set()        # evidence that got a new complete version in this job
        for item in job_items(self.db, job_id):
            if item["status"] != "pending":
                continue
            if self._heartbeat(job_id) == "cancelling":
                final = "cancelled"
                break
            ev = self.cat.evidence.get(item["evidence_id"])
            if ev is None:
                out = Outcome("failed", "no longer in the catalog")
            else:
                latest = self.store.load(target.name, ev.id)
                stale = sorted(set(ev.inputs) & fresh)
                newer = stale_inputs(self.store, self.cat, target, ev, latest) if latest and job["stale"] else []
                if latest and not job["force"] and not stale and not newer:
                    out = Outcome("skipped", f"already collected (v{latest.version})", latest.version)
                else:
                    self._set_item(job_id, item["seq"], "running", started=True)
                    try:
                        out = self.collect(target, ev, job_id=job_id, seq=item["seq"],
                                           inputs_from=job["inputs_from"] or "")
                    except Exception as e:  # never leave an item running
                        out = Outcome("failed", f"error: {e}")
                    if latest and stale and not job["force"]:
                        out.message = (out.message + "; " if out.message else "") + \
                            f"collected again: input {', '.join(stale)} was updated in this job"
                    elif latest and newer and not job["force"]:
                        out.message = (out.message + "; " if out.message else "") + \
                            f"collected again: input {', '.join(newer)} is newer than the one it read"
            if out.status == "complete":
                fresh.add(item["evidence_id"])
            self._set_item(job_id, item["seq"], "cancelled" if out.status == "stopped" else out.status,
                           message=out.message, version=out.version,
                           exit_code=out.exit_code, finished=True)
            if out.status == "cancelled":
                final = "cancelled"
                break
        with self.db.tx() as conn:
            if final == "cancelled":
                conn.execute("UPDATE job_items SET status = 'cancelled' WHERE job_id = ? AND status = 'pending'",
                             (job_id,))
            conn.execute("UPDATE jobs SET status = ?, finished_at = ? WHERE id = ?",
                         (final, dbmod.utcnow(), job_id))
            self.db.audit(conn, "worker", "job.finish", job=job_id, status=final)
        return final

    def _set_item(self, job_id, seq, status, *, message="", version=None, exit_code=None,
                  started=False, finished=False):
        now = dbmod.utcnow()
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE job_items SET status = ?, message = ?, version = COALESCE(?, version),"
                " exit_code = COALESCE(?, exit_code),"
                " started_at = CASE WHEN ? THEN ? ELSE started_at END,"
                " finished_at = CASE WHEN ? THEN ? ELSE finished_at END WHERE job_id = ? AND seq = ?",
                (status, message, version, exit_code, started, now, finished, now, job_id, seq))

    # ---- worker ---------------------------------------------------------

    def _dead(self, job: dict) -> bool:
        """True when the worker of a running job is gone: its process on this host
        no longer exists, or it sent no heartbeat for WSTG_JOB_STALE_SECONDS.
        recover() runs between jobs, so a running job of this very process is a leftover."""
        if stale(self.db, self.cfg, job) or not job["heartbeat_at"]:
            return True
        host, _, pid = (job["worker"] or "").rpartition(":")
        if host == socket.gethostname() and pid.isdigit():
            if int(pid) == os.getpid():
                return True
            try:
                os.kill(int(pid), 0)
            except ProcessLookupError:
                return True
            except PermissionError:
                return False
        return False

    def recover(self) -> list[int]:
        """Mark jobs left running by a worker that is gone as interrupted.
        Jobs whose worker is alive (another process) are left alone.
        A later job in the same mode skips what was already collected."""
        rows = self.db.query("SELECT * FROM jobs WHERE status IN ('running', 'cancelling')")
        ids = [r["id"] for r in rows if self._dead(dict(r))]
        if ids:
            with self.db.tx() as conn:
                for i in ids:
                    conn.execute("UPDATE job_items SET status = 'failed', message = 'interrupted'"
                                 " WHERE job_id = ? AND status = 'running'", (i,))
                    conn.execute("UPDATE jobs SET status = 'interrupted', finished_at = ? WHERE id = ?",
                                 (dbmod.utcnow(), i))
                    self.db.audit(conn, "worker", "job.interrupted", job=i)
            from . import nuclei_run, zap_run
            zap_run.recover_containers(self.db, ids)    # a scanner container outlives its worker otherwise
            nuclei_run.recover_containers(self.db, ids)
        # Temp folders of interrupted collections are never evidence. Keep the one
        # a live job is writing, and young ones (a manual edit being saved).
        busy = {(r["name"], r["evidence_id"]) for r in self.db.query(
            "SELECT t.name, ji.evidence_id FROM job_items ji JOIN jobs j ON j.id = ji.job_id"
            " JOIN targets t ON t.id = j.target_id"
            " WHERE j.status IN ('running', 'cancelling') AND ji.status = 'running'")}
        now = time.time()
        for tmp in self.cfg.evidence_root.glob("*/*/.tmp-*"):
            if (tmp.parent.parent.name, tmp.parent.name) in busy:
                continue
            try:
                age = now - tmp.stat().st_mtime
            except OSError:
                continue
            if age < 60:
                continue
            owner = _tmp_owner(tmp.name)
            # A live writer (a capture or a manual edit storing a big file) is left alone; a
            # folder of an old naming (no pid) only when young, and any after a day.
            if owner and age < TMP_MAX_AGE and _pid_alive(owner):
                continue
            shutil.rmtree(tmp, ignore_errors=True)
        return ids

    def claim(self, job_id: int | None = None) -> int | None:
        """Take the oldest queued job (or job `job_id`, when it is still queued)."""
        with self.db.tx() as conn:
            if job_id is None:
                row = conn.execute("SELECT id FROM jobs WHERE status = 'queued' ORDER BY id LIMIT 1").fetchone()
            else:
                row = conn.execute("SELECT id FROM jobs WHERE status = 'queued' AND id = ?", (job_id,)).fetchone()
            if not row:
                return None
            now = dbmod.utcnow()
            conn.execute("UPDATE jobs SET status = 'running', started_at = ?, heartbeat_at = ?, worker = ?"
                         " WHERE id = ?", (now, now, self.worker, row[0]))
            return row[0]

    def serve(self, once: bool = False, poll: float = 2.0) -> None:
        self.recover()
        last_recover = time.monotonic()
        while True:
            job_id = self.claim()
            if job_id is not None:
                self.run_job(job_id)
                continue
            if once:
                return
            if time.monotonic() - last_recover > 60:
                self.recover()
                last_recover = time.monotonic()
            time.sleep(poll)


SSH_OPTIONS = ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15",
               "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4"]
RESERVED = {"stdout.txt", "stderr.txt", "command.txt", "meta.json"}
MAX_FETCH_BYTES = 200 * 1024 * 1024


class Remote:
    """Run a command on the jump host over SSH (key authentication only).

    BatchMode never waits for a password; StrictHostKeyChecking needs the host
    key in ~/.ssh/known_hosts (connect once by hand first).
    """

    def __init__(self, dest: str, env: dict[str, str]):
        self.dest, self.env = dest, env

    def ssh(self, script: str) -> list[str]:
        return ["ssh", *SSH_OPTIONS, self.dest, "--", script]

    def run(self, script: str, timeout: int = 60) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(self.ssh(script), stdin=subprocess.DEVNULL, capture_output=True,
                                  env=self.env, timeout=timeout)
        except FileNotFoundError:
            raise RunError("tool not installed: ssh") from None
        except subprocess.TimeoutExpired:
            raise RunError(f"ssh to {self.dest} timed out") from None

    def prepare(self, tool: str) -> str:
        """Check the tool on the jump host and create a temporary folder there."""
        r = self.run(f"command -v {shlex.quote(tool)} >/dev/null 2>&1 || exit 127; "
                      "mktemp -d /tmp/wstg2.XXXXXXXX", 30)
        if r.returncode == 127:
            raise RunError(f"tool not installed on {self.dest}: {tool}")
        if r.returncode != 0:
            last = (r.stderr.decode(errors="replace").strip().splitlines() or [""])[-1]
            raise RunError(f"ssh to {self.dest} failed (exit {r.returncode}): {last}")
        rdir = r.stdout.decode().strip()
        if not re.fullmatch(r"/tmp/wstg2\.[A-Za-z0-9]+", rdir):
            raise RunError(f"unexpected temporary folder from {self.dest}: {rdir!r}")
        return rdir

    def command(self, rdir: str, argv: list[str], timeout: int) -> list[str]:
        # exec keeps the shell's PID, so .wstg-pid names the `timeout` process,
        # which passes SIGTERM on to the tool.
        return self.ssh(f"cd {rdir} && echo $$ > .wstg-pid && "
                        f"exec timeout -k 10 {int(timeout)} {shlex.join(argv)}")

    def stop(self, rdir: str) -> None:
        try:
            self.run(f"kill -TERM $(cat {rdir}/.wstg-pid) 2>/dev/null; true", 30)
        except RunError:
            pass

    def fetch(self, rdir: str, dest: Path) -> None:
        """Copy the files the command wrote back (tar over SSH, safe extraction)."""
        r = self.run(f"tar -C {rdir} --exclude=./.wstg-pid -cf - .", 300)
        if r.returncode != 0:
            raise RunError(f"cannot copy the output back from {self.dest} (tar exit {r.returncode})")
        if len(r.stdout) > MAX_FETCH_BYTES:
            raise RunError("output files larger than 200 MB")
        with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:") as tf:
            members = [m for m in tf.getmembers()
                       if (m.isfile() or m.isdir()) and os.path.normpath(m.name) not in RESERVED | {"."}]
            tf.extractall(dest, members=members, filter="data")

    def cleanup(self, rdir: str) -> None:
        try:
            self.run(f"rm -rf -- {rdir}", 30)
        except RunError:
            pass


def _stopped_early(ev: catmod.Evidence, folder: Path) -> str:
    """A message when stdout/stderr say the tool stopped before finishing."""
    for name in ("stdout.txt", "stderr.txt"):
        p = folder / name
        if not p.exists():
            continue
        with open(p, "rb") as f:
            f.seek(max(0, p.stat().st_size - 1024 * 1024))
            tail = f.read().decode(errors="replace")
        for rx in ev.incomplete_if:
            m = re.search(rx, tail)
            if m:
                return f"stopped early (incomplete result): {m.group(0)[:200]}"
    return ""


def _kill(proc: subprocess.Popen) -> None:
    """Stop the command and everything it started (own process group)."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue


def stale(db: dbmod.Database, cfg: Config, job: dict) -> bool:
    """True when a running job's worker stopped sending heartbeats."""
    if job["status"] not in ("running", "cancelling") or not job["heartbeat_at"]:
        return False
    from datetime import datetime, timezone
    hb = datetime.fromisoformat(job["heartbeat_at"].replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - hb).total_seconds() > cfg.job_stale_seconds

