-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- Nullable. A scan stores the report predicate evidenceTime when that value
-- is UTC RFC3339 with a Z suffix. Inserts that omit the column stay valid.
-- This view does not decide acceptance: one approvals row is not a quorum,
-- and the witness day is not now(). Store.FindingStatus applies the trust
-- document at the recorded witness time.
ALTER TABLE scans ADD COLUMN witness_time TIMESTAMPTZ;

CREATE OR REPLACE VIEW finding_status AS
SELECT
    f.id AS finding_id,
    CASE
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
