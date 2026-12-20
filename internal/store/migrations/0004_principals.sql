-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

CREATE TABLE principals (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    UNIQUE (issuer, subject)
);
REVOKE ALL ON TABLE principals FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE principals TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON principals
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE role_bindings (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals (id),
    project_id TEXT NOT NULL REFERENCES projects (id),
    role_name TEXT NOT NULL,
    UNIQUE (principal_id, project_id, role_name)
);
REVOKE ALL ON TABLE role_bindings FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE role_bindings TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON role_bindings
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE audit_events (
    id TEXT PRIMARY KEY,
    principal_id TEXT REFERENCES principals (id),
    action TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
REVOKE ALL ON TABLE audit_events FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE audit_events TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

-- open, accepted, resolved, expired are derived. No table stores them.
CREATE VIEW finding_status AS
SELECT
    f.id AS finding_id,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM approval_requests ar
            JOIN approvals a ON a.request_id = ar.id
            WHERE ar.fingerprint = f.fingerprint
                AND ar.expires_at <= now()
                AND NOT EXISTS (
                    SELECT 1 FROM revocations r WHERE r.request_id = ar.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM consumptions c WHERE c.request_id = ar.id
                )
        ) THEN 'expired'
        WHEN EXISTS (
            SELECT 1
            FROM approval_requests ar
            JOIN approvals a ON a.request_id = ar.id
            WHERE ar.fingerprint = f.fingerprint
                AND (ar.expires_at IS NULL OR ar.expires_at > now())
                AND NOT EXISTS (
                    SELECT 1 FROM revocations r WHERE r.request_id = ar.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM consumptions c WHERE c.request_id = ar.id
                )
        ) THEN 'accepted'
        WHEN f.last_scan_id IS DISTINCT FROM (
            SELECT s.id
            FROM scans s
            WHERE s.project_id = f.project_id
            ORDER BY s.scanned_at DESC, s.id DESC
            LIMIT 1
        ) THEN 'resolved'
        ELSE 'open'
    END AS status
FROM findings f;
GRANT SELECT ON finding_status TO pqtrail_app;

SET LOCAL ROLE NONE;
