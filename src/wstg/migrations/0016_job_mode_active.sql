-- Allow the "active" collection mode: the Active probes tier (self-driving active probes,
-- run together once the owner has agreed the test window), alongside the read-only
-- "light" and "full" reconnaissance runs.
--
-- SQLite cannot alter a CHECK constraint in place, and job_items references jobs with
-- ON DELETE CASCADE, so dropping jobs would cascade-delete job_items. Rebuild jobs
-- without triggering the cascade: copy job_items into a plain table (no foreign key),
-- drop the child and the parent, rebuild the parent with the new CHECK, then restore the
-- child. foreign_keys stays ON; every job_id still has a matching jobs row throughout.

CREATE TABLE jobs_new (
    id           INTEGER PRIMARY KEY,
    target_id    INTEGER NOT NULL REFERENCES targets (id),
    mode         TEXT    NOT NULL CHECK (mode IN ('light', 'full', 'active')),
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
    stale        INTEGER NOT NULL DEFAULT 0
);
INSERT INTO jobs_new (id, target_id, mode, status, created_at, created_by, started_at,
                      finished_at, heartbeat_at, worker, stop_seq, evidence_id, force, stale)
    SELECT id, target_id, mode, status, created_at, created_by, started_at,
           finished_at, heartbeat_at, worker, stop_seq, evidence_id, force, stale FROM jobs;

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
