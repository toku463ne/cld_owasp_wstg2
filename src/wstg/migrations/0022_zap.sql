-- ZAP Automation Framework plans built from the evidence, and imported ZAP reports.
--
-- A plan (zap_configs) is generated per target and tag. It is a proposal until an admin
-- approves it after reading the diff; only the approved plan can be downloaded, and its
-- sha256 is checked on download. A new proposal does not change the approved one.
CREATE TABLE zap_configs (
    id          INTEGER PRIMARY KEY,
    target_id   INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id      INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL CHECK (status IN ('proposed', 'approved', 'superseded')),
    yaml        TEXT    NOT NULL,
    sha256      TEXT    NOT NULL,
    plan        TEXT    NOT NULL,              -- JSON: draft, sources, warnings, verification markers
    created_at  TEXT    NOT NULL,
    created_by  TEXT    NOT NULL,
    approved_at TEXT,
    approved_by TEXT
);
CREATE INDEX zap_configs_target ON zap_configs (target_id, tag_id, status);

-- One row per imported report; the report file itself is a version of the zap-report evidence.
CREATE TABLE zap_reports (
    id           INTEGER PRIMARY KEY,
    target_id    INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id       INTEGER NOT NULL DEFAULT 0,
    evidence_ver INTEGER NOT NULL,             -- version of zap-report holding the file
    file_name    TEXT    NOT NULL,
    generated    TEXT    NOT NULL DEFAULT '',  -- the report's own timestamp
    instances    INTEGER NOT NULL DEFAULT 0,
    checked      INTEGER NOT NULL DEFAULT 0,   -- responses with a body to check the login state on
    logged_out   INTEGER NOT NULL DEFAULT 0,   -- of those, answered as logged out
    warnings     TEXT    NOT NULL DEFAULT '',  -- JSON list
    imported_at  TEXT    NOT NULL,
    imported_by  TEXT    NOT NULL
);

-- One row per alert instance (rule, URL, parameter) of a report.
CREATE TABLE zap_alerts (
    id          INTEGER PRIMARY KEY,
    report_id   INTEGER NOT NULL REFERENCES zap_reports (id) ON DELETE CASCADE,
    target_id   INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id      INTEGER NOT NULL DEFAULT 0,
    rule_id     TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    risk        TEXT    NOT NULL DEFAULT '',
    confidence  TEXT    NOT NULL DEFAULT '',
    method      TEXT    NOT NULL DEFAULT '',
    url         TEXT    NOT NULL,
    param       TEXT    NOT NULL DEFAULT '',
    attack      TEXT    NOT NULL DEFAULT '',   -- cut to 300 characters
    evidence    TEXT    NOT NULL DEFAULT '',   -- cut to 300 characters
    wstg        TEXT    NOT NULL DEFAULT '',   -- space-separated WSTG test ids from the alert's tags
    logged_out  INTEGER NOT NULL DEFAULT 0,
    verdict     TEXT    NOT NULL DEFAULT '-' CHECK (verdict IN ('-', 'confirmed', 'false-positive')),
    verdict_by  TEXT    NOT NULL DEFAULT '',
    verdict_at  TEXT    NOT NULL DEFAULT '',
    ai_verdict  TEXT    NOT NULL DEFAULT '',   -- draft only: never applied by itself
    ai_reason   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX zap_alerts_report ON zap_alerts (report_id);
CREATE INDEX zap_alerts_target ON zap_alerts (target_id, tag_id);

-- alertFilter entries: made by a person from a false-positive alert, one rule + URL +
-- parameter each, with a date by which it must be reviewed (an expired filter is left
-- out of the next plan until it is extended).
CREATE TABLE zap_filters (
    id         INTEGER PRIMARY KEY,
    target_id  INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id     INTEGER NOT NULL DEFAULT 0,
    rule_id    TEXT    NOT NULL,
    url_regex  TEXT    NOT NULL,
    param      TEXT    NOT NULL DEFAULT '',
    reason     TEXT    NOT NULL DEFAULT '',
    review_by  TEXT    NOT NULL,               -- YYYY-MM-DD
    active     INTEGER NOT NULL DEFAULT 1,
    created_at TEXT    NOT NULL,
    created_by TEXT    NOT NULL,
    UNIQUE (target_id, tag_id, rule_id, url_regex, param)
);
