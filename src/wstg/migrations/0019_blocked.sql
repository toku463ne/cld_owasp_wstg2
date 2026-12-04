-- "Blocked": a collection whose requests were answered by a WAF/CDN in front of the
-- target (block or challenge page), found by edge.py when the version is stored. It is
-- kept apart from failed: the collection ran, but a blocked request says nothing about
-- the application, so evidence marked blocked is never the basis of a pass.
-- blocked = 1 when a block was found; blocked_note says how much (also in meta.json `edge`).
ALTER TABLE evidence_versions ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE evidence_versions ADD COLUMN blocked_note TEXT NOT NULL DEFAULT '';
