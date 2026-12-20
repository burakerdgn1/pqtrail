-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- Nullable so rows written before this migration stay valid.
-- A request the server accepts sets project_id and envelope.
ALTER TABLE approval_requests
    ADD COLUMN project_id TEXT REFERENCES projects (id),
    ADD COLUMN envelope BYTEA,
    ADD COLUMN requester TEXT;

ALTER TABLE approvals
    ADD COLUMN request_digest TEXT;

SET LOCAL ROLE NONE;
