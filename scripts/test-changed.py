#!/usr/bin/env python3
"""Run only the tests a change can affect.

    uv run scripts/test-changed.py [--since REF] [--slow] [--all] [--list] [-- PYTEST ARGS]

Changed files are the working tree against HEAD plus untracked files (or, with --since,
everything changed since REF, e.g. origin/main). They are mapped to tests:

  tests/test_*.py               that file
  src/wstg/<m>.py               tests named test_<m>*.py and tests importing <m>, for <m>
                                and every module of the package that imports it (directly or
                                through others, including imports inside functions)
                                (not through web.py / cli.py, which import nearly everything)
  src/wstg/web_<x>.py, templates/
                                also the tests that request that module's routes
  src/wstg/web.py, shared templates, static/
                                every test that starts the web app
  catalog/                      tests that load the real catalog
  core (db, config, migrations, conftest, pyproject, uv.lock)
                                the whole suite
  docs/, *.md                   nothing

Tests marked `slow` (they wait on purpose: time-based probes) are left out unless --slow
is given. Run the whole suite (`uv run pytest -q`) before a commit.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "wstg"
TESTS = ROOT / "tests"
CORE = {"src/wstg/db.py", "src/wstg/config.py", "src/wstg/__init__.py", "tests/conftest.py",
        "pyproject.toml", "uv.lock"}
CORE_DIRS = ("src/wstg/migrations/",)
WEB_TEST_RE = re.compile(r"def test_\w+\([^)]*\b(app|admin_client|guest_client|client)\b|create_app\(")
CATALOG_TEST_RE = re.compile(r"\b(catalog|catmod)\.load\(")
_IMPORT_RE = re.compile(r"^\s*from\s+(?:\.|wstg)\s+import\s+\(?([^)\n]+)|^\s*from\s+(?:\.|wstg\.)(\w+)\s+import"
                        r"|^\s*import\s+wstg\.(\w+)", re.M)


def git(*args: str) -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def changed(since: str | None) -> list[str]:
    files = git("diff", "--name-only", since) if since else git("diff", "--name-only", "HEAD")
    return sorted(set(files + git("ls-files", "--others", "--exclude-standard")))


def imports(text: str) -> set[str]:
    out = set()
    for names, mod1, mod2 in _IMPORT_RE.findall(text):
        if mod1 or mod2:
            out.add(mod1 or mod2)
        for part in names.split(","):
            name = part.strip().split(" as ")[0].strip()
            if re.fullmatch(r"\w+", name):
                out.add(name)
    return out


# Modules that import nearly everything (the app factory and the CLI). A change does not
# spread through them: their own tests run when they change themselves, and the whole
# suite runs before a commit.
AGGREGATORS = {"web", "cli"}
SHARED_TEMPLATES = {"base.html", "target_base.html", "_macros.html"}
_ROUTE_RE = re.compile(r'@app\.(?:get|post|route)\("([^"]+)"')
_RENDER_RE = re.compile(r'render_template\("([^"]+)"')


def importers_closure(mods: set[str]) -> set[str]:
    """`mods` plus every package module that imports one of them, transitively (not
    through the aggregators)."""
    graph = {p.stem: imports(p.read_text(errors="replace")) for p in SRC.glob("*.py")}
    out, todo = set(mods), list(mods)
    while todo:
        m = todo.pop()
        for name, deps in graph.items():
            if name in AGGREGATORS and name not in mods:
                continue
            if m in deps and name not in out:
                out.add(name)
                todo.append(name)
    return out


def route_marks(module: str) -> set[str]:
    """Literal path pieces of a web module's routes (/t/<name>/scanners/zap -> /scanners/zap),
    to find the tests that request them."""
    p = SRC / f"{module}.py"
    marks = set()
    for route in _ROUTE_RE.findall(p.read_text(errors="replace")) if p.exists() else []:
        lit = re.split(r"<[^>]+>", route.replace("/t/<name>", "", 1))[0].rstrip("/")
        if len(lit) > 2:
            marks.add(lit)
    # A section route (/tools) would match every test of the section: keep the specific ones.
    return {m for m in marks if m.count("/") > 1 or not any(o.startswith(m + "/") for o in marks)}


def template_modules(name: str) -> set[str]:
    return {p.stem for p in SRC.glob("web*.py") if f'"{name}"' in p.read_text(errors="replace")}


def select(files: list[str]) -> tuple[set[str] | None, list[str]]:
    """(test files, reasons). None = the whole suite."""
    tests = {p.name: p.read_text(errors="replace") for p in TESTS.glob("test_*.py")}
    chosen, why, mods = set(), [], set()
    web = catalog = False
    for f in files:
        if f in CORE or f.startswith(CORE_DIRS):
            return None, [f"{f} is core: whole suite"]
        if f.startswith("tests/test_") and f.endswith(".py"):
            if Path(ROOT / f).exists():
                chosen.add(Path(f).name)
        elif f.startswith("src/wstg/templates/"):
            name = Path(f).name
            owners = template_modules(name)
            if name in SHARED_TEMPLATES or not owners:
                web = True
            else:
                mods |= owners
        elif f.startswith("src/wstg/static/"):
            web = True
        elif f.startswith("src/wstg/") and f.endswith(".py"):
            mods.add(Path(f).stem)
        elif f.startswith("catalog/"):
            catalog = True
        elif f.startswith("scripts/") and f.endswith(".sh"):
            chosen |= {n for n, text in tests.items() if Path(f).name in text}
    closure = importers_closure(mods) if mods else set()
    if closure:
        why.append("modules: " + ", ".join(sorted(closure)))
    if "web" in closure:
        web = True
    marks = set().union(*(route_marks(m) for m in closure if m.startswith("web_"))) if closure else set()
    if marks:
        why.append("web routes: " + ", ".join(sorted(marks)))
        chosen |= {n for n, text in tests.items() if any(mk in text for mk in marks)}
    for m in closure:
        rx = re.compile(rf"\bwstg\.{m}\b|^\s*from\s+wstg\s+import\s+[^\n]*\b{m}\b|^\s*from\s+wstg\.{m}\s+import", re.M)
        for name, text in tests.items():
            if name == f"test_{m}.py" or name.startswith(f"test_{m}_") or rx.search(text):
                chosen.add(name)
    if web:
        why.append("web app changed: every test that starts it")
        chosen |= {n for n, text in tests.items() if WEB_TEST_RE.search(text)}
    if catalog:
        why.append("catalog changed: tests that load the real catalog")
        chosen |= {n for n, text in tests.items() if CATALOG_TEST_RE.search(text)}
        chosen.add("test_catalog.py")
    return {c for c in chosen if (TESTS / c).exists()}, why


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--since", help="compare with this ref instead of the working tree against HEAD")
    ap.add_argument("--slow", action="store_true", help="include tests marked slow")
    ap.add_argument("--all", action="store_true", help="run the whole suite")
    ap.add_argument("--list", action="store_true", help="print the selection, run nothing")
    ap.add_argument("pytest_args", nargs="*", help="passed to pytest (put them after --)")
    args = ap.parse_args()
    files = changed(args.since)
    sel, why = (None, ["--all"]) if args.all else select(files)
    print(f"# {len(files)} changed file(s)")
    for w in why:
        print(f"# {w}")
    if sel is not None and not sel:
        print("# no test is affected")
        return 0
    targets = ["tests"] if sel is None else [f"tests/{n}" for n in sorted(sel)]
    print(f"# {'whole suite' if sel is None else f'{len(sel)} test file(s)'}"
          + ("" if args.slow else ", slow tests left out (--slow to include)"))
    if args.list:
        print("\n".join(targets))
        return 0
    cmd = [sys.executable, "-m", "pytest", "-q", *([] if args.slow else ["-m", "not slow"]), *targets,
           *args.pytest_args]
    return subprocess.call(cmd, cwd=ROOT)


if __name__ == "__main__":
    sys.exit(main())
