-- Origin-direct run: reach the web server directly, around the WAF/CDN.
--
-- A tag can carry an origin IP (optionally ip:port). While that tag is selected,
-- the collection run connects to that IP instead of resolving the host name, so
-- it tests whether the origin refuses connections that do not come through the
-- CDN. The IP must be authorized in the target's scope record (origin_ips), the
-- host name and TLS SNI stay the FQDN, and which IP was used is recorded with the
-- run (jobs.resolve) and each version it produced (meta.json "resolve").
ALTER TABLE scopes ADD COLUMN origin_ips TEXT NOT NULL DEFAULT '';
ALTER TABLE tags ADD COLUMN origin TEXT NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN resolve TEXT NOT NULL DEFAULT '';
