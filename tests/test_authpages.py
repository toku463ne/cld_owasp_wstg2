"""wstg-authpages: the soft-404-aware view of the auth-pages evidence."""
from __future__ import annotations

from pathlib import Path

from wstg import authpages as ap


def _ev(tmp_path, lines: list[str], pages: dict[str, str]) -> Path:
    d = tmp_path / "auth-pages" / "v1"
    (d / "pages").mkdir(parents=True)
    (d / "stdout.txt").write_text("\n".join(lines) + "\n")
    for name, body in pages.items():
        (d / "pages" / name).write_text(body)
    return d


BASE_URL = "https://x.test/wstg-nonexistent-9c3f1a-soft404-probe"
FILLER = "<html><body>Not found. " + ("filler " * 800) + "</body></html>"


def test_soft_404_site_drops_catch_all_lines_and_bodies(tmp_path):
    d = _ev(tmp_path, [
        f"200 5000 text/html {BASE_URL} -> ",            # baseline: the site soft-404s with 200
        "200 5008 text/html https://x.test/login -> ",   # within tolerance of the baseline -> catch-all
        "200 9001 text/html https://x.test/register -> ",  # clearly different -> a real page
        "404 120 text/html https://x.test/signup -> ",
    ], {
        "_soft404-baseline.html": FILLER,
        "login.html": FILLER,                            # identical to the baseline body
        "register.html": "<form action=/reg><input name=user></form>",
    })
    assert ap.real_lines(d) == ["200 9001 text/html https://x.test/register -> "]
    files = [p.name for p in ap.real_files(d, [])]
    assert files == ["register.html"]                    # login.html (== baseline) and the baseline are dropped


def test_proper_404_site_keeps_every_real_200(tmp_path):
    d = _ev(tmp_path, [
        f"404 120 text/html {BASE_URL} -> ",             # baseline is a real 404: nothing is a soft-404
        "200 5008 text/html https://x.test/login -> ",
        "404 120 text/html https://x.test/signup -> ",
    ], {"_soft404-baseline.html": "nope"})
    assert ap.real_lines(d) == ["200 5008 text/html https://x.test/login -> "]


def test_without_a_baseline_everything_non_404_is_kept(tmp_path):
    d = _ev(tmp_path, [
        "200 5008 text/html https://x.test/login -> ",
        "404 120 text/html https://x.test/signup -> ",
    ], {"login.html": "x", "register.html": "y"})       # no baseline file / line
    assert ap.real_lines(d) == ["200 5008 text/html https://x.test/login -> "]
    assert sorted(p.name for p in ap.real_files(d, [])) == ["login.html", "register.html"]


def test_content_type_with_a_space_does_not_misread_the_url(tmp_path):
    d = _ev(tmp_path, [
        f"200 5000 text/html; charset=utf-8 {BASE_URL} -> ",
        "200 9001 text/html; charset=utf-8 https://x.test/register -> ",
    ], {"_soft404-baseline.html": FILLER})
    assert ap.real_lines(d) == ["200 9001 text/html; charset=utf-8 https://x.test/register -> "]


def test_files_can_be_restricted_to_named_pages(tmp_path):
    d = _ev(tmp_path, [f"200 10 text/html {BASE_URL} -> "], {
        "_soft404-baseline.html": "aaaa",
        "register.html": "a real registration form",
        "login.html": "a real login form",
    })
    got = {p.name for p in ap.real_files(d, ["register.html", "missing.html"])}
    assert got == {"register.html"}                      # only the named, existing, non-baseline file


def test_cli_prints_lines_and_absolute_file_paths(tmp_path, capsys):
    d = _ev(tmp_path, [
        f"200 5000 text/html {BASE_URL} -> ",
        "200 9001 text/html https://x.test/register -> ",
    ], {"_soft404-baseline.html": FILLER, "register.html": "<form>"})
    assert ap.main(["lines", str(d)]) == 0
    assert "register" in capsys.readouterr().out
    assert ap.main(["files", str(d)]) == 0
    out = capsys.readouterr().out.strip()
    assert out.endswith("register.html") and Path(out).is_absolute()
