-- What a person needs to read a ZAP alert (the table showed rule id, URL and evidence only).
--
-- zap_rules: ZAP's own text of each rule of a report (description, solution, references, CWE),
-- once per report and rule. zap_alerts: the instance's other info, a cut of the response
-- around the evidence (where it landed: a script string, an attribute, HTML), and the request
-- ZAP sent with Cookie / Authorization values removed (prefills the Replay tool).
CREATE TABLE zap_rules (
    report_id   INTEGER NOT NULL REFERENCES zap_reports (id) ON DELETE CASCADE,
    rule_id     TEXT    NOT NULL,
    name        TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    solution    TEXT    NOT NULL DEFAULT '',
    reference   TEXT    NOT NULL DEFAULT '',   -- one URL per line
    cwe         TEXT    NOT NULL DEFAULT '',
    otherinfo   TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (report_id, rule_id)
);

ALTER TABLE zap_alerts ADD COLUMN otherinfo TEXT NOT NULL DEFAULT '';
ALTER TABLE zap_alerts ADD COLUMN snippet   TEXT NOT NULL DEFAULT '';
ALTER TABLE zap_alerts ADD COLUMN request   TEXT NOT NULL DEFAULT '';
