-- Jobs that re-collect stale evidence (an input such as har-browse has a newer version
-- than the one the evidence was collected from). stale = 1: an item is collected again
-- when one of its inputs is newer than the one recorded in its version, and skipped
-- once it is up to date, so an interrupted run goes on where it stopped.
ALTER TABLE jobs ADD COLUMN stale INTEGER NOT NULL DEFAULT 0;
