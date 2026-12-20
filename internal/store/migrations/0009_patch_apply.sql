-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- One consumed apply-patch approval may write its target once. A rolled-back
-- tree cannot reuse the same approval. The table is append-only.
CREATE TABLE patch_applies (
    approval_id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON TABLE patch_applies FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE patch_applies TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON patch_applies
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

SET LOCAL ROLE NONE;
