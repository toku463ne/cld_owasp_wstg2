-- ZAP 'session' plan: the session cookie is checked before the container starts
-- (zap_session.py). A run is refused when the check finds the cookie logged out,
-- unless the tester chose to run anyway; that choice is kept on the job.
ALTER TABLE jobs ADD COLUMN session_check INTEGER NOT NULL DEFAULT 1;
