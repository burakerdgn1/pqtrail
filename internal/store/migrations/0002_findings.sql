-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects (id),
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    asset_id TEXT NOT NULL REFERENCES assets (id),
    first_scan_id TEXT NOT NULL REFERENCES scans (id),
    last_scan_id TEXT NOT NULL REFERENCES scans (id),
    UNIQUE (project_id, fingerprint)
);
REVOKE ALL ON TABLE findings FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE findings TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON findings
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE finding_observations (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings (id),
    scan_id TEXT NOT NULL REFERENCES scans (id),
    severity TEXT NOT NULL,
    deadline TIMESTAMPTZ,
    policy_digest BYTEA NOT NULL,
    UNIQUE (finding_id, scan_id)
);
REVOKE ALL ON TABLE finding_observations FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE finding_observations TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON finding_observations
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

SET LOCAL ROLE NONE;
