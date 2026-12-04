-- Tags: labels that say under which condition evidence was collected (e.g. cf-off, cf-on).
-- A tag belongs to one target and is put on evidence versions; one version can carry
-- several tags. A target has at most one selected tag: new versions get it, and the
-- `latest` link of every evidence folder points to the newest complete version that
-- carries it (no selected tag = the newest complete version of all).

CREATE TABLE tags (
    id         INTEGER PRIMARY KEY,
    target_id  INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,                  -- lower-case label: cf-off
    note       TEXT    NOT NULL DEFAULT '',       -- what the condition is
    created_at TEXT    NOT NULL,
    created_by TEXT    NOT NULL,
    UNIQUE (target_id, name)
);

CREATE TABLE evidence_version_tags (
    version_id INTEGER NOT NULL REFERENCES evidence_versions (id) ON DELETE CASCADE,
    tag_id     INTEGER NOT NULL REFERENCES tags (id) ON DELETE CASCADE,
    created_at TEXT    NOT NULL,
    created_by TEXT    NOT NULL,
    PRIMARY KEY (version_id, tag_id)
);

CREATE INDEX evidence_version_tags_tag ON evidence_version_tags (tag_id);

-- The selected tag of a target. No row = no tag selected.
CREATE TABLE selected_tags (
    target_id INTEGER PRIMARY KEY REFERENCES targets (id) ON DELETE CASCADE,
    tag_id    INTEGER NOT NULL REFERENCES tags (id) ON DELETE CASCADE
);

-- The tag that was selected when a job was queued ('' = none), so a job and its items
-- are shown with the condition they collected under.
ALTER TABLE jobs ADD COLUMN tag TEXT NOT NULL DEFAULT '';
