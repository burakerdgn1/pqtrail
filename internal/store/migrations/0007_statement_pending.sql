-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- Not history: the app inserts a statement before the log append and deletes
-- it after the durable row commits. project_id is kept for an approval-request
-- so a crash can restore that project. A log leaf has no project.
CREATE TABLE statement_pending (
    kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    leaf BYTEA NOT NULL,
    project_id TEXT REFERENCES projects (id),
    PRIMARY KEY (kind, subject_id)
);
REVOKE ALL ON TABLE statement_pending FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON TABLE statement_pending TO pqtrail_app;

SET LOCAL ROLE NONE;
