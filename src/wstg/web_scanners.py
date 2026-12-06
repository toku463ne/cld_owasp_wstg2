"""Scanners tab: the outside scanners (ZAP, Nuclei; Interactsh planned) the tool plans, runs and reads back.

The Tools tab keeps the helpers that move one WSTG test forward; a scanner here runs from an
approved plan as a worker job (scanjob.py) and its results link to the WSTG tests.
"""
from __future__ import annotations

from flask import Flask, abort, g, render_template, session

from . import db as dbmod
from . import scanjob
from . import targets as tmod
from .config import Config
from .web import login_required

SCANNERS = [
    {"endpoint": "scanner_zap", "mode": "zap", "title": "ZAP",
     "summary": "OWASP ZAP Automation Framework plan built from the evidence (scope, excluded URLs, technologies, "
                "login or a person's session), approved, then run here in docker or by hand. The JSON report is "
                "read back: alerts link to their WSTG tests, false positives become alert filters with a review "
                "date."},
    {"endpoint": "scanner_nuclei", "mode": "nuclei", "title": "Nuclei",
     "summary": "Template scan for known vulnerabilities, exposures and misconfigurations: a plan from the scope record "
                "(template folders, excluded tags, severities, rate limit, no out-of-band server), approved, then run "
                "here in docker. Each hit links to WSTG tests through catalog/nuclei/wstg.yaml and is marked confirmed "
                "or false positive by a person."},
    {"endpoint": None, "mode": "interactsh", "title": "Interactsh",
     "summary": "Self-hosted out-of-band receiver for blind SSRF / XXE / injection checks; the interactions are "
                "listed here. Planned (S4)."},
]


def register(app: Flask, cfg: Config, db: dbmod.Database) -> None:

    @app.get("/t/<name>/scanners")
    @login_required
    def scanners_tab(name: str):
        t = tmod.get(db, name)
        if not t:
            abort(404)
        g.target = t
        session["target"] = t.name
        jobs = {s["mode"]: scanjob.latest_job(db, t, s["mode"]) for s in SCANNERS}
        return render_template("scanners_tab.html", tab="scanners", scanners=SCANNERS,
                               jobs={k: v for k, v in jobs.items() if v})
