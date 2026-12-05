-- ZAP runs as worker jobs: mode 'zap' runs the approved ZAP plan of the selected tag in a
-- docker container (zap_run.py). zap_config records which approved plan (zap_configs.id)
-- the job was queued for; the worker checks its sha256 again before it starts.
--
-- Same rebuild as 0016 (SQLite cannot alter a CHECK constraint in place).

CREATE TABLE jobs_new (
    id           INTEGER PRIMARY KEY,
    target_id    INTEGER NOT NULL REFERENCES targets (id),
    mode         TEXT    NOT NULL CHECK (mode IN ('light', 'full', 'active', 'zap')),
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
    zap_config   INTEGER
);
INSERT INTO jobs_new (id, target_id, mode, status, created_at, created_by, started_at, finished_at,
                      heartbeat_at, worker, stop_seq, evidence_id, force, stale, tag, inputs_from, resolve)
    SELECT id, target_id, mode, status, created_at, created_by, started_at, finished_at,
           heartbeat_at, worker, stop_seq, evidence_id, force, stale, tag, inputs_from, resolve FROM jobs;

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
