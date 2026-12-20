-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- Status is derived. Accepted beats an older expired approval for the same
-- fingerprint. A revoked in-date approval keeps that fingerprint from being
-- expired. Resolved means the latest project scan has no observation.
CREATE OR REPLACE VIEW finding_status AS
SELECT
    f.id AS finding_id,
    CASE
        WHEN EXISTS (
            SELECT 1
            FROM approval_requests ar
            JOIN approvals a ON a.request_id = ar.id
            WHERE ar.fingerprint = f.fingerprint
                AND ar.expires_at IS NOT NULL
                AND ar.expires_at > now()
                AND NOT EXISTS (
                    SELECT 1 FROM revocations r WHERE r.request_id = ar.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM consumptions c WHERE c.request_id = ar.id
                )
        ) THEN 'accepted'
        WHEN EXISTS (
            SELECT 1
            FROM approval_requests ar
            JOIN approvals a ON a.request_id = ar.id
            WHERE ar.fingerprint = f.fingerprint
                AND ar.expires_at IS NOT NULL
                AND ar.expires_at <= now()
                AND NOT EXISTS (
                    SELECT 1 FROM revocations r WHERE r.request_id = ar.id
                )
                AND NOT EXISTS (
                    SELECT 1 FROM consumptions c WHERE c.request_id = ar.id
                )
        )
        AND NOT EXISTS (
            SELECT 1
            FROM approval_requests ar
            JOIN approvals a ON a.request_id = ar.id
            JOIN revocations r ON r.request_id = ar.id
            WHERE ar.fingerprint = f.fingerprint
                AND ar.expires_at IS NOT NULL
                AND ar.expires_at > now()
        ) THEN 'expired'
        WHEN NOT EXISTS (
            SELECT 1
            FROM finding_observations o
            WHERE o.finding_id = f.id
                AND o.scan_id = (
                    SELECT s.id
                    FROM scans s
                    WHERE s.project_id = f.project_id
                    ORDER BY s.scanned_at DESC, s.id DESC
                    LIMIT 1
                )
        ) THEN 'resolved'
        ELSE 'open'
    END AS status
FROM findings f;
GRANT SELECT ON finding_status TO pqtrail_app;

SET LOCAL ROLE NONE;
