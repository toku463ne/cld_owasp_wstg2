"""wstg-arjun (arjunrun.py) with a fake `arjun` on PATH, and the probes reading its hidden parameters."""

import json
import os
import stat
import sys

import pytest

from wstg import arjunrun
from wstg import catalog as catmod
from wstg import inject

BASE = "https://www.example.com"

FAKE = r'''#!PYTHON
import json, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
args = sys.argv[1:]
(here / "argv.json").write_text(json.dumps(args))
with open(here / "calls.txt", "a") as f:
    f.write(args[args.index("-u") + 1] + "\n")
url = args[args.index("-u") + 1]
out = pathlib.Path(args[args.index("-oJ") + 1])
mode = (here / "mode").read_text().strip() if (here / "mode").exists() else "ok"
if mode == "fail" or (mode == "failone" and url.endswith("/search")):
    sys.exit(1)
if mode == "slow":
    import time
    time.sleep(3)
if mode in ("ok", "slow") and url.endswith("/search"):
    out.write_text(json.dumps({url: {"method": "GET", "params": ["q", "debug", "admin"], "headers": {}}}))
sys.exit(0)
'''


@pytest.fixture
def fake_arjun(tmp_path, monkeypatch):
    bin_ = tmp_path / "fakebin"
    bin_.mkdir()
    exe = bin_ / "arjun"
    exe.write_text(FAKE.replace("PYTHON", sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("WSTG_RESOLVE", raising=False)
    return bin_


@pytest.fixture
def katana(tmp_path):
    d = tmp_path / "katana"
    d.mkdir()
    (d / "katana.txt").write_text("\n".join([
        f"{BASE}/", f"{BASE}/about", f"{BASE}/search?q=a", f"{BASE}/search?q=b", f"{BASE}/static/app.js",
        f"{BASE}/logout", f"{BASE}/item.php", "https://other.example.net/search?x=1", "http://www.example.com/plain",
    ]) + "\n")
    return d


def test_endpoints_of_the_base_host_most_promising_first(katana):
    eps = arjunrun.endpoints(BASE, katana, None)
    urls = [e["url"] for e in eps]
    assert urls[0] == f"{BASE}/search" and eps[0]["query"] == [("q", "a")]
    assert f"{BASE}/item.php" in urls and f"{BASE}/" in urls
    assert not any("app.js" in u or "logout" in u or "other.example.net" in u or u.startswith("http:") for u in urls)
    assert urls.index(f"{BASE}/item.php") < urls.index(f"{BASE}/")


def test_run_writes_hidden_params(fake_arjun, katana, tmp_path, capsys):
    out = tmp_path / "out"
    assert arjunrun.main(["--base", BASE + "/", "--katana", str(katana), "--out", str(out), "--agree",
                          "--rate", "5"]) == 0
    doc = json.loads((out / "hidden-params.json").read_text())
    first = doc["endpoints"][0]
    assert first["url"] == f"{BASE}/search" and first["known"] == ["q"] and first["hidden"] == ["debug", "admin"]
    argv = json.loads((fake_arjun / "argv.json").read_text())
    assert "--passive" not in argv and argv[argv.index("--rate-limit") + 1] == "5" and argv[argv.index("-m") + 1] == "GET"
    assert (out / "targets.txt").read_text().splitlines()[0] == f"{BASE}/search"
    o = capsys.readouterr().out
    assert f"HIDDEN {BASE}/search  debug, admin" in o and "2 hidden parameter(s) on 1 of" in o
    assert arjunrun.load(out)[0]["hidden"] == ["debug", "admin"]


def test_refusals(fake_arjun, katana, tmp_path, monkeypatch):
    out = str(tmp_path / "out")
    assert arjunrun.main(["--base", BASE, "--katana", str(katana), "--out", out]) == 2           # no --agree
    assert arjunrun.main(["--base", BASE, "--out", out, "--agree"]) == 4                         # nothing to read
    (fake_arjun / "mode").write_text("fail")
    assert arjunrun.main(["--base", BASE, "--katana", str(katana), "--out", out, "--agree"]) == 1
    monkeypatch.setenv("WSTG_RESOLVE", "www.example.com:443:203.0.113.10")
    assert arjunrun.main(["--base", BASE, "--katana", str(katana), "--out", out, "--agree"]) == 3
    monkeypatch.delenv("WSTG_RESOLVE")
    monkeypatch.setenv("PATH", "/nonexistent")
    assert arjunrun.main(["--base", BASE, "--katana", str(katana), "--out", out, "--agree"]) == 3


def test_nothing_found_is_complete_with_no_hidden(fake_arjun, katana, tmp_path):
    (fake_arjun / "mode").write_text("none")
    out = tmp_path / "out"
    assert arjunrun.main(["--base", BASE, "--katana", str(katana), "--out", str(out), "--agree"]) == 0
    assert arjunrun.load(out) == [] and (out / "arjun.json").read_text().strip() == "{}"
    assert (out / "arjun.log").is_file()


def test_probes_get_the_hidden_parameters(katana, tmp_path):
    arj = tmp_path / "arjun"
    arj.mkdir()
    (arj / "hidden-params.json").write_text(json.dumps({"base": BASE, "endpoints": [
        {"url": f"{BASE}/item.php", "query": [], "known": [], "hidden": ["debug"]},
        {"url": f"{BASE}/search", "query": [["q", "a"]], "known": ["q"], "hidden": ["admin"]},
        {"url": "https://other.example.net/x", "query": [], "known": [], "hidden": ["evil"]},
        {"url": f"{BASE}/none", "query": [], "known": [], "hidden": []}]}))
    without = inject.gather(BASE, katana, None)
    reqs = inject.gather(BASE, katana, None, arj)
    added = [r for r in reqs if r not in without]
    assert sorted(tuple(r.names) for r in added) == [("debug",), ("q", "admin")]
    assert all("other.example.net" not in r.url for r in reqs)
    assert inject.gather(BASE, katana, None, tmp_path / "missing") == without


def test_catalog_wires_hidden_params_into_the_active_probes():
    cat = catmod.load()
    ev = cat.evidence["hidden-params"]
    assert ev.level == "active" and ev.heavy and not ev.mutating
    for eid in ("sqli-tests", "ssrf-tests", "client-redirect-tests", "error-handling-tests"):
        e = cat.evidence[eid]
        assert "hidden-params" in e.inputs and "{ev:hidden-params}" in e.argv


def test_each_endpoint_alone_and_the_time_budget(fake_arjun, katana, tmp_path, capsys, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setattr(arjunrun, "MIN_LEFT", 1)
    (fake_arjun / "mode").write_text("slow")
    # 3 s per endpoint, 5 s budget: the first one is done, the second is cut, the rest not started
    assert arjunrun.main(["--base", BASE + "/", "--katana", str(katana), "--out", str(out), "--agree",
                          "--budget", "5"]) == 0
    doc = json.loads((out / "hidden-params.json").read_text())
    assert [e["url"] for e in doc["endpoints"]] == [f"{BASE}/search"] and doc["endpoints"][0]["hidden"] == ["debug", "admin"]
    nt = doc["not_tried"]
    assert len(nt) == len(arjunrun.endpoints(BASE, katana, None)) - 1
    assert "while Arjun ran on it" in nt[0]["why"] and all("time budget" in x["why"] for x in nt)
    o = capsys.readouterr().out
    assert "not tried for lack of time" in o and f"HIDDEN {BASE}/search" in o
    assert arjunrun.load(out)[0]["hidden"] == ["debug", "admin"]          # the probes read what was found
    assert len((fake_arjun / "calls.txt").read_text().split()) == 2


def test_one_failing_endpoint_does_not_lose_the_others(fake_arjun, katana, tmp_path):
    out = tmp_path / "out"
    (fake_arjun / "mode").write_text("fail")
    assert arjunrun.main(["--base", BASE + "/", "--katana", str(katana), "--out", str(out), "--agree"]) == 1
    doc = json.loads((out / "hidden-params.json").read_text())
    assert all(e.get("error") for e in doc["endpoints"])
    (fake_arjun / "mode").write_text("failone")
    assert arjunrun.main(["--base", BASE + "/", "--katana", str(katana), "--out", str(out), "--agree"]) == 0
    doc = json.loads((out / "hidden-params.json").read_text())
    errs = [e["url"] for e in doc["endpoints"] if e.get("error")]
    assert errs == [f"{BASE}/search"] and len(doc["endpoints"]) > 1


def test_a_stopped_run_goes_on_from_the_next_endpoint(fake_arjun, katana, tmp_path, capsys, monkeypatch):
    out, resume = tmp_path / "out", tmp_path / "resume"
    args = ["--base", BASE + "/", "--katana", str(katana), "--agree", "--resume", str(resume)]
    monkeypatch.setattr(arjunrun, "MIN_LEFT", 1)
    (fake_arjun / "mode").write_text("slow")
    # stopped after the first endpoint (here: the time budget; a worker restart leaves the same)
    assert arjunrun.main(args + ["--out", str(out), "--budget", "5"]) == 0
    kept = json.loads((resume / arjunrun.RESUME_FILE).read_text())
    assert [d["url"] for d in kept["done"]] == [f"{BASE}/search"]
    (fake_arjun / "calls.txt").unlink()
    (fake_arjun / "mode").write_text("ok")
    out2 = tmp_path / "out2"                                       # a new collection: a new temp folder
    assert arjunrun.main(args + ["--out", str(out2)]) == 0
    assert "1 endpoint(s) already done in an earlier run" in capsys.readouterr().out
    calls = (fake_arjun / "calls.txt").read_text().split()
    assert f"{BASE}/search" not in calls and len(calls) == len(arjunrun.endpoints(BASE, katana, None)) - 1
    doc = json.loads((out2 / "hidden-params.json").read_text())
    assert doc["endpoints"][0] == kept["done"][0] and doc["not_tried"] == []
    assert len(doc["endpoints"]) == len(calls) + 1
    assert json.loads((out2 / "arjun.json").read_text())[f"{BASE}/search"]["params"] == ["q", "debug", "admin"]
    # other settings: the kept results are not used
    (fake_arjun / "calls.txt").unlink()
    assert arjunrun.main(args + ["--out", str(tmp_path / "out3"), "--rate", "5"]) == 0
    assert f"{BASE}/search" in (fake_arjun / "calls.txt").read_text().split()


def test_a_failed_endpoint_is_tried_again(fake_arjun, katana, tmp_path):
    resume = tmp_path / "resume"
    (fake_arjun / "mode").write_text("failone")
    assert arjunrun.main(["--base", BASE + "/", "--katana", str(katana), "--agree", "--resume", str(resume),
                          "--out", str(tmp_path / "out")]) == 0
    kept = json.loads((resume / arjunrun.RESUME_FILE).read_text())
    assert f"{BASE}/search" not in [d["url"] for d in kept["done"]] and kept["done"]


def test_catalog_keeps_the_progress_between_runs():
    ev = catmod.load().evidence["hidden-params"]
    assert "--resume" in ev.argv and "{resume}" in ev.argv
