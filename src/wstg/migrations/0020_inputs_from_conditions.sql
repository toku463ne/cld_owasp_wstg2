-- T4: an active-probe run can read the reconnaissance evidence of another tag (the "known
-- attack surface" run, --inputs-from): the job remembers which tag its {ev:ID} inputs were
-- resolved from ('' = the selected tag, as before).
ALTER TABLE jobs ADD COLUMN inputs_from TEXT NOT NULL DEFAULT '';

-- Free-text run conditions of a tag: the source address the test ran from, the proxy, the
-- WAF/CDN settings at the time, whether it went to the origin directly. Recorded by the
-- tester; shown in the comparison so a difference between two tags is read with its context.
ALTER TABLE tags ADD COLUMN conditions TEXT NOT NULL DEFAULT '';
