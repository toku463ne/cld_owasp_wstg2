"""Run the analysis command of a scenario step automatically (`auto_run: true`).

Analysis commands read collected evidence only (grep, jq, openssl x509 on files...),
so the tool runs them itself instead of the tester copying them into a shell. The
output is shown under the step and goes into the AI prompt.

Safety: `check()` (used by `wstg catalog-check`) allows only commands whose every
program is in LOCAL_TOOLS, so an auto-run command never sends traffic to the
target or anywhere else. Commands run with bash in a fresh temporary folder, with
a small environment (no proxy variables), a timeout, and an output cap.

Results are cached per target in `<evidence>/<target>/.analysis/<key>.json`; the
key covers the rendered command and the version of every evidence it reads, so a
new evidence version runs the command again.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import catalog as catmod
from . import db as dbmod

TIMEOUT = 30
MAX_OUTPUT = 256 * 1024

# Programs that only read and transform local files.
LOCAL_TOOLS = {
    "grep", "jq", "sed", "awk", "sort", "uniq", "tr", "cut", "cat", "head", "tail", "wc",
    "comm", "perl", "find", "printf", "echo", "tee", "base64", "xxd", "cd", "true", "test",
    "openssl",   # x509 only, see below
    "gitleaks",  # detect --no-git / dir only (scans files), see below
    "wstg-har",  # this project's HAR analyser (reads *.har, prints value-free facts)
    "wstg-authpages",  # this project's soft-404 filter for auth-pages (reads files, sends nothing)
    "wstg-ffuf", # this project's ffuf JSON judge (reads the JSON, sends nothing)
    "wstg-pmsg", # this project's postMessage analyser (reads collected scripts, sends nothing)
    "wstg-flash", # this project's Flash/SWF finder (reads collected markup + *.har, sends nothing)
    "wstg-expose", # this project's internal-address finder (reads crawl + *.har, sends nothing)
}
SHELL_WORDS = {"{", "}", "!"}
PUNCT = set("|&;()<>")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def check(command: str) -> list[str]:
    """Problems that keep `command` from running automatically."""
    try:
        lex = shlex.shlex(command.replace("$(", " $( ").replace("\n", " ; "), posix=True,
                          punctuation_chars="|&;()<>")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError as e:
        return [f"cannot parse the command: {e}"]
    problems, expect, after_redirect = [], True, False
    for i, tok in enumerate(tokens):
        if tok == "$":
            continue
        if set(tok) <= PUNCT:
            if set(tok) & set("|&;("):
                expect, after_redirect = True, False
            elif set(tok) & set("<>"):
                after_redirect = True
            continue
        if after_redirect:
            after_redirect = False
            continue
        if not expect:
            continue
        if tok in SHELL_WORDS or ASSIGN_RE.match(tok):
            continue
        expect = False
        name = tok.rsplit("/", 1)[-1]
        if name not in LOCAL_TOOLS:
            problems.append(f"'{tok}' is not a local tool (allowed: {', '.join(sorted(LOCAL_TOOLS))})")
        elif name == "openssl" and (i + 1 >= len(tokens) or tokens[i + 1] != "x509"):
            problems.append("openssl may run only as 'openssl x509' (reads a file)")
        elif name == "gitleaks" and not (i + 1 < len(tokens) and (
                tokens[i + 1] == "dir" or (tokens[i + 1] == "detect" and "--no-git" in tokens[i + 2:i + 12]))):
            problems.append("gitleaks may run only as 'gitleaks dir' or 'gitleaks detect --no-git' (scans files)")
    if not catmod.EV_REF_RE.search(command):
        problems.append("reads no evidence ({ev:ID})")
    return problems


@dataclass
class Result:
    status: str              # ok | missing | error
    output: str = ""
    exit_code: int | None = None
    ran_at: str = ""
    versions: dict | None = None
    note: str = ""


def _versions(command: str, ev_paths: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """{evidence id: version folder name} for every {ev:ID}, and the ids not collected."""
    found, missing = {}, []
    for eid in dict.fromkeys(catmod.EV_REF_RE.findall(command)):
        p = ev_paths.get(eid)
        link = Path(p) if p else None
        if link and link.is_symlink() and (link.parent / os.readlink(link)).is_dir():
            found[eid] = os.readlink(link)
        else:
            missing.append(eid)
    return found, missing


def run(cache_dir: Path, raw_command: str, rendered: str, ev_paths: dict[str, str],
        *, cached_only: bool = False) -> Result:
    """Run (or read from the cache) the rendered command of one step. With `cached_only`,
    return the cached result if present but never execute (so a caller that only needs a
    quick view - e.g. an estimate - cannot block on a slow analysis command)."""
    versions, missing = _versions(raw_command, ev_paths)
    if missing:
        return Result("missing", note="not run: evidence not collected: " + ", ".join(missing))
    key = hashlib.sha256(json.dumps([rendered, versions], sort_keys=True).encode()).hexdigest()[:32]
    cached = cache_dir / f"{key}.json"
    if cached.is_file():
        try:
            d = json.loads(cached.read_text())
            return Result(d["status"], d["output"], d.get("exit_code"), d["ran_at"], d["versions"], d.get("note", ""))
        except (ValueError, KeyError):
            pass
    if cached_only:
        return Result("pending", note="not run (no cached analysis)")
    cache_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".run-", dir=cache_dir))
    # Put the running interpreter's bin dir on PATH so this project's console scripts
    # (wstg-har) are found wherever the app is installed (venv, uv, system).
    path = os.pathsep.join([str(Path(sys.executable).parent),
                            os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")])
    env = {"PATH": path, "LANG": "C.UTF-8", "HOME": str(work)}
    status, note, code = "ok", "", None
    try:
        with open(work / ".out", "wb") as out:
            proc = subprocess.Popen(["bash", "-c", rendered], cwd=work, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True)
            try:
                code = proc.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, 9)
                proc.wait()
                status, note = "error", f"timed out after {TIMEOUT} s"
        data = (work / ".out").read_bytes()
    except OSError as e:
        data, status, note = b"", "error", f"cannot run: {e}"
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if len(data) > MAX_OUTPUT:
        data, note = data[:MAX_OUTPUT], (note + "; " if note else "") + f"output cut at {MAX_OUTPUT} bytes"
    res = Result(status, data.decode(errors="replace"), code, dbmod.utcnow(), versions, note)
    if status == "ok":   # a timeout or error is tried again next time
        tmp = cached.with_suffix(".tmp")
        tmp.write_text(json.dumps(res.__dict__))
        tmp.replace(cached)
    return res
