-- Scanners other than ZAP (Nuclei first): one table of plans, one of reports, one of hits,
-- and the job mode that runs a scanner's approved plan.
--
-- A plan (scanner_plans) is generated per scanner, target and tag. It is a proposal until an
-- admin approves it with the sha256 they saw; a run reads only the approved plan, after its
-- hash is checked. ZAP keeps its own zap_configs (0022).
CREATE TABLE scanner_plans (
    id          INTEGER PRIMARY KEY,
    scanner     TEXT    NOT NULL,
    target_id   INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id      INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL CHECK (status IN ('proposed', 'approved', 'superseded')),
    text        TEXT    NOT NULL,
    sha256      TEXT    NOT NULL,
    plan        TEXT    NOT NULL,              -- JSON: draft, warnings
    created_at  TEXT    NOT NULL,
    created_by  TEXT    NOT NULL,
    approved_at TEXT,
    approved_by TEXT
);
CREATE INDEX scanner_plans_target ON scanner_plans (scanner, target_id, tag_id, status);

-- One row per stored result file; the file itself is a version of the scanner's evidence.
CREATE TABLE scanner_reports (
    id           INTEGER PRIMARY KEY,
    scanner      TEXT    NOT NULL,
    target_id    INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id       INTEGER NOT NULL DEFAULT 0,
    evidence_ver INTEGER NOT NULL,
    file_name    TEXT    NOT NULL,
    hits         INTEGER NOT NULL DEFAULT 0,
    job_id       INTEGER,
    warnings     TEXT    NOT NULL DEFAULT '',  -- JSON list
    imported_at  TEXT    NOT NULL,
    imported_by  TEXT    NOT NULL
);
CREATE INDEX scanner_reports_target ON scanner_reports (scanner, target_id, tag_id);

-- One row per hit (template/rule, URL, matcher) of a report.
CREATE TABLE scanner_hits (
    id          INTEGER PRIMARY KEY,
    report_id   INTEGER NOT NULL REFERENCES scanner_reports (id) ON DELETE CASCADE,
    target_id   INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id      INTEGER NOT NULL DEFAULT 0,
    rule_id     TEXT    NOT NULL,              -- Nuclei: template id
    name        TEXT    NOT NULL DEFAULT '',
    severity    TEXT    NOT NULL DEFAULT '',
    url         TEXT    NOT NULL DEFAULT '',
    matcher     TEXT    NOT NULL DEFAULT '',
    extracted   TEXT    NOT NULL DEFAULT '',   -- cut to 300 characters
    tags        TEXT    NOT NULL DEFAULT '',   -- the template's tags, comma-separated
    wstg        TEXT    NOT NULL DEFAULT '',   -- space-separated WSTG test ids
    verdict     TEXT    NOT NULL DEFAULT '-' CHECK (verdict IN ('-', 'confirmed', 'false-positive')),
    verdict_by  TEXT    NOT NULL DEFAULT '',
    verdict_at  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX scanner_hits_report ON scanner_hits (report_id);

-- Mode 'nuclei' runs the approved Nuclei plan (nuclei_run.py); scan_plan records which
-- approved plan (scanner_plans.id) the job was queued for. Same rebuild as 0023.
CREATE TABLE jobs_new (
    id           INTEGER PRIMARY KEY,
    target_id    INTEGER NOT NULL REFERENCES targets (id),
    mode         TEXT    NOT NULL CHECK (mode IN ('light', 'full', 'active', 'zap', 'nuclei')),
    status       TEXT    NOT NULL CHECK (status IN ('queued', 'running', 'cancelling', 'done', 'cancelled', 'interrupted')),
    created_at   TEXT    NOT NULL,
    created_by   TEXT    NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    heartbeat_at TEXT,
    worker       TEXT    NOT NULL DEFAULT '',
    stop_seq     INTEGER,
    evidence_id  TEXT    NOT NULL DEFAULT '',
    force        INTEGER NOT NULL DEFAULT 0,
    stale        INTEGER NOT NULL DEFAULT 0,
    tag          TEXT    NOT NULL DEFAULT '',
    inputs_from  TEXT    NOT NULL DEFAULT '',
    resolve      TEXT    NOT NULL DEFAULT '',
    zap_config   INTEGER,
    scan_plan    INTEGER
);
INSERT INTO jobs_new (id, target_id, mode, status, created_at, created_by, started_at, finished_at,
                      heartbeat_at, worker, stop_seq, evidence_id, force, stale, tag, inputs_from, resolve,
                      zap_config)
    SELECT id, target_id, mode, status, created_at, created_by, started_at, finished_at,
           heartbeat_at, worker, stop_seq, evidence_id, force, stale, tag, inputs_from, resolve,
           zap_config FROM jobs;

CREATE TABLE job_items_bak AS SELECT * FROM job_items;
DROP TABLE job_items;
DROP TABLE jobs;
ALTER TABLE jobs_new RENAME TO jobs;

CREATE TABLE job_items (
    job_id      INTEGER NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    evidence_id TEXT    NOT NULL,
    status      TEXT    NOT NULL CHECK (status IN ('pending', 'running', 'skipped', 'complete', 'failed', 'refused', 'cancelled')),
    started_at  TEXT,
    finished_at TEXT,
    exit_code   INTEGER,
    version     INTEGER,
    message     TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, seq)
);
INSERT INTO job_items (job_id, seq, evidence_id, status, started_at, finished_at, exit_code, version, message)
    SELECT job_id, seq, evidence_id, status, started_at, finished_at, exit_code, version, message FROM job_items_bak;
DROP TABLE job_items_bak;

CREATE INDEX jobs_status ON jobs (status);
