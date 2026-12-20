-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

CREATE TABLE trust_versions (
    version INTEGER PRIMARY KEY,
    digest BYTEA NOT NULL,
    envelope BYTEA NOT NULL
);
REVOKE ALL ON TABLE trust_versions FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE trust_versions TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON trust_versions
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE approval_requests (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    fingerprint TEXT,
    action_digest BYTEA,
    expires_at TIMESTAMPTZ,
    CONSTRAINT approval_requests_subject_check CHECK (
        (fingerprint IS NOT NULL AND action_digest IS NULL)
        OR (fingerprint IS NULL AND action_digest IS NOT NULL)
    )
);
REVOKE ALL ON TABLE approval_requests FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE approval_requests TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES approval_requests (id),
    approver TEXT NOT NULL,
    envelope BYTEA NOT NULL
);
REVOKE ALL ON TABLE approvals FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE approvals TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON approvals
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE consumptions (
    request_id TEXT NOT NULL,
    leaf BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    CONSTRAINT consumptions_request_id_key UNIQUE (request_id),
    CONSTRAINT consumptions_log_index_check CHECK (log_index >= 0)
);
REVOKE ALL ON TABLE consumptions FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE consumptions TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON consumptions
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE revocations (
    request_id TEXT NOT NULL,
    leaf BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    CONSTRAINT revocations_request_id_key UNIQUE (request_id),
    CONSTRAINT revocations_log_index_check CHECK (log_index >= 0)
);
REVOKE ALL ON TABLE revocations FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE revocations TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON revocations
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE log_entries (
    log_index BIGINT PRIMARY KEY,
    leaf BYTEA NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    CONSTRAINT log_entries_leaf_key UNIQUE (leaf),
    CONSTRAINT log_entries_log_index_check CHECK (log_index >= 0)
);
REVOKE ALL ON TABLE log_entries FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE log_entries TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON log_entries
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

-- Not history: the app inserts it before the log append and deletes it after.
CREATE TABLE consumption_pending (
    request_id TEXT NOT NULL,
    leaf BYTEA NOT NULL,
    CONSTRAINT consumption_pending_request_id_key UNIQUE (request_id)
);
REVOKE ALL ON TABLE consumption_pending FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON TABLE consumption_pending TO pqtrail_app;

SET LOCAL ROLE NONE;
