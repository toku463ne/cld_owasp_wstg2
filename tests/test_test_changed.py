"""scripts/test-changed.py: which tests a change selects (reads the repository only)."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("test_changed", ROOT / "scripts" / "test-changed.py")
tc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tc)


def test_core_change_runs_everything():
    for f in ("src/wstg/db.py", "src/wstg/config.py", "src/wstg/migrations/0001_init.sql", "tests/conftest.py"):
        assert tc.select([f])[0] is None, f


def test_docs_select_nothing():
    assert tc.select(["docs/PLAN.md", "README.md"])[0] == set()


def test_a_test_file_selects_itself():
    assert tc.select(["tests/test_zap.py"])[0] == {"test_zap.py"}


def test_a_leaf_module_selects_its_own_tests():
    sel, _ = tc.select(["src/wstg/cryp.py"])
    assert {"test_cryp.py", "test_cryp_run.py"} <= sel
    assert "test_zap.py" not in sel and "test_inject.py" not in sel


def test_importers_are_followed_but_not_through_web_and_cli():
    sel, why = tc.select(["src/wstg/zapgen.py"])
    assert "test_zap.py" in sel
    assert "web" not in tc.importers_closure({"zapgen"}) and "cli" not in tc.importers_closure({"zapgen"})
    web = tc.select(["src/wstg/web.py"])[0]                        # the app factory: every app test
    assert "test_zap.py" in web and len(web) > 40


def test_a_page_template_selects_the_tests_of_its_routes():
    sel = tc.select(["src/wstg/templates/scanner_zap.html"])[0]
    assert "test_zap.py" in sel and "test_inject.py" not in sel and len(sel) <= 3
    shared = tc.select(["src/wstg/templates/base.html"])[0]
    assert "test_zap.py" in shared and len(shared) > 10


def test_catalog_change_selects_catalog_tests():
    assert "test_catalog.py" in tc.select(["catalog/zap/tech.yaml"])[0]


def test_route_marks_drop_section_prefixes():
    marks = tc.route_marks("web_zap")
    assert {"/scanners/zap", "/scanners/zap/generate"} <= marks and "/scanners" not in marks
