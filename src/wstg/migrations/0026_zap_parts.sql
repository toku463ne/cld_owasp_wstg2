-- ZAP run in parts, resumable (zap_parts.py).
--
-- A campaign is one complete scan of a target/tag with one approved plan: a discovery
-- container (spider + spiderAjax, crawled requests exported), then one container per part
-- (a group of requests: import, passive scan, active scan, report). A run continues the
-- open campaign of the approved plan and skips the parts already done, so a session that
-- expires (a person's cookie lives ~20 min) costs only the part that was running.
-- The part request files and part reports live in <target>/_zap-run/campaign-N/ until the
-- last part is done; then one zap-report version holds them all (never a partial one).
CREATE TABLE zap_campaigns (
    id            INTEGER PRIMARY KEY,
    target_id     INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id        INTEGER NOT NULL DEFAULT 0,
    config_id     INTEGER NOT NULL,              -- the approved zap_configs row it runs
    sha256        TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'closed')),
    discovered_at TEXT,                          -- discovery done: the parts exist
    created_at    TEXT    NOT NULL,
    created_by    TEXT    NOT NULL,
    finished_at   TEXT,
    evidence_ver  INTEGER                        -- the zap-report version of a done campaign
);
CREATE INDEX zap_campaigns_target ON zap_campaigns (target_id, tag_id, status);

CREATE TABLE zap_parts (
    id          INTEGER PRIMARY KEY,
    campaign_id INTEGER NOT NULL REFERENCES zap_campaigns (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,
    label       TEXT    NOT NULL,                -- the path prefixes it holds
    requests    INTEGER NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'complete', 'failed')),
    job_id      INTEGER,                         -- the job that ran it last
    session     TEXT    NOT NULL DEFAULT '',     -- where that job's cookie came from
    instances   INTEGER NOT NULL DEFAULT 0,      -- alert instances in its report
    message     TEXT    NOT NULL DEFAULT '',
    finished_at TEXT,
    UNIQUE (campaign_id, seq)
);

-- 1 = the job runs the plan in parts (a campaign); 0 = one container, as before.
ALTER TABLE jobs ADD COLUMN zap_parts INTEGER NOT NULL DEFAULT 0;
