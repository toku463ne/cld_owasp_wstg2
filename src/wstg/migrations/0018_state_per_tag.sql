-- Judgement state per tag. Step verdicts, tester status overrides and reviews, evidence
-- comments and AI reviews belong to the condition (tag) they were made under, so the same
-- test can be pass under one tag and fail under another. tag_id 0 = no tag selected
-- (everything from before tags is 0). Findings stay one per issue; finding_tags records
-- the tags a finding was reproduced under.
--
-- The primary keys change, so the three keyed tables are rebuilt. No table references
-- them, so nothing cascades.

CREATE TABLE step_verdicts_new (
    target_id  INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id     INTEGER NOT NULL DEFAULT 0,
    test_id    TEXT    NOT NULL,
    step       INTEGER NOT NULL,
    verdict    TEXT    NOT NULL CHECK (verdict IN ('pass', 'fail', 'no need')),
    updated_at TEXT    NOT NULL,
    updated_by TEXT    NOT NULL,
    PRIMARY KEY (target_id, tag_id, test_id, step)
);
INSERT INTO step_verdicts_new (target_id, test_id, step, verdict, updated_at, updated_by)
    SELECT target_id, test_id, step, verdict, updated_at, updated_by FROM step_verdicts;
DROP TABLE step_verdicts;
ALTER TABLE step_verdicts_new RENAME TO step_verdicts;

CREATE TABLE test_reviews_new (
    target_id       INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id          INTEGER NOT NULL DEFAULT 0,
    test_id         TEXT    NOT NULL,
    no_need         INTEGER NOT NULL DEFAULT 0 CHECK (no_need IN (0, 1)),
    tester_review   TEXT    NOT NULL DEFAULT '',
    updated_at      TEXT    NOT NULL,
    updated_by      TEXT    NOT NULL,
    status_override TEXT    NOT NULL DEFAULT ''
        CHECK (status_override IN ('', 'started', 'pass', 'fail', 'no need')),
    PRIMARY KEY (target_id, tag_id, test_id)
);
INSERT INTO test_reviews_new (target_id, test_id, no_need, tester_review, updated_at, updated_by, status_override)
    SELECT target_id, test_id, no_need, tester_review, updated_at, updated_by, status_override FROM test_reviews;
DROP TABLE test_reviews;
ALTER TABLE test_reviews_new RENAME TO test_reviews;

CREATE TABLE evidence_comments_new (
    target_id   INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    tag_id      INTEGER NOT NULL DEFAULT 0,
    evidence_id TEXT    NOT NULL,
    comment     TEXT    NOT NULL DEFAULT '',
    collected   INTEGER NOT NULL DEFAULT 0,   -- 1 = tester marks the evidence satisfied by the comment
    updated_at  TEXT    NOT NULL,
    updated_by  TEXT    NOT NULL,
    PRIMARY KEY (target_id, tag_id, evidence_id)
);
INSERT INTO evidence_comments_new (target_id, evidence_id, comment, collected, updated_at, updated_by)
    SELECT target_id, evidence_id, comment, collected, updated_at, updated_by FROM evidence_comments;
DROP TABLE evidence_comments;
ALTER TABLE evidence_comments_new RENAME TO evidence_comments;

ALTER TABLE ai_reviews ADD COLUMN tag_id INTEGER NOT NULL DEFAULT 0;
DROP INDEX ai_reviews_test;
CREATE INDEX ai_reviews_test ON ai_reviews (target_id, tag_id, test_id, id);

-- Until now the state was shared by every tag of a target. A target that already has
-- tags keeps seeing it under each of them: the rows are copied to every existing tag.
INSERT INTO step_verdicts (target_id, tag_id, test_id, step, verdict, updated_at, updated_by)
    SELECT s.target_id, g.id, s.test_id, s.step, s.verdict, s.updated_at, s.updated_by
    FROM step_verdicts s JOIN tags g ON g.target_id = s.target_id WHERE s.tag_id = 0;
INSERT INTO test_reviews (target_id, tag_id, test_id, no_need, tester_review, updated_at, updated_by, status_override)
    SELECT s.target_id, g.id, s.test_id, s.no_need, s.tester_review, s.updated_at, s.updated_by, s.status_override
    FROM test_reviews s JOIN tags g ON g.target_id = s.target_id WHERE s.tag_id = 0;
INSERT INTO evidence_comments (target_id, tag_id, evidence_id, comment, collected, updated_at, updated_by)
    SELECT s.target_id, g.id, s.evidence_id, s.comment, s.collected, s.updated_at, s.updated_by
    FROM evidence_comments s JOIN tags g ON g.target_id = s.target_id WHERE s.tag_id = 0;
INSERT INTO ai_reviews (target_id, tag_id, test_id, created_at, created_by, answer, review, results)
    SELECT s.target_id, g.id, s.test_id, s.created_at, s.created_by, s.answer, s.review, s.results
    FROM ai_reviews s JOIN tags g ON g.target_id = s.target_id WHERE s.tag_id = 0 ORDER BY s.id;

-- The tags a finding was reproduced under.
CREATE TABLE finding_tags (
    finding_id INTEGER NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    tag_id     INTEGER NOT NULL REFERENCES tags (id) ON DELETE CASCADE,
    created_at TEXT    NOT NULL,
    created_by TEXT    NOT NULL,
    PRIMARY KEY (finding_id, tag_id)
);
