-- +goose NO TRANSACTION
-- +goose Up
CREATE ROLE pqtrail_migrate NOLOGIN NOINHERIT;
CREATE ROLE pqtrail_app NOLOGIN NOINHERIT;
GRANT pqtrail_migrate TO CURRENT_USER;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO pqtrail_migrate;
GRANT USAGE ON SCHEMA public TO pqtrail_app;
GRANT SELECT ON TABLE goose_db_version TO pqtrail_app;

SET ROLE pqtrail_migrate;

-- +goose StatementBegin
CREATE FUNCTION pqtrail_reject_history_change() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'pqtrail: history table is append-only';
END;
$fn$;
-- +goose StatementEnd

CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
REVOKE ALL ON TABLE projects FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE projects TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON projects
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE scans (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects (id),
    commit_sha TEXT NOT NULL,
    cbom_digest BYTEA NOT NULL,
    evidence_package BYTEA NOT NULL,
    uploader TEXT NOT NULL,
    scanned_at TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON TABLE scans FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE scans TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON scans
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE assets (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects (id),
    stable_id TEXT NOT NULL,
    UNIQUE (project_id, stable_id)
);
REVOKE ALL ON TABLE assets FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE assets TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON assets
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE scan_assets (
    scan_id TEXT NOT NULL REFERENCES scans (id),
    asset_id TEXT NOT NULL REFERENCES assets (id),
    component JSONB NOT NULL,
    occurrences JSONB NOT NULL,
    PRIMARY KEY (scan_id, asset_id)
);
REVOKE ALL ON TABLE scan_assets FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE scan_assets TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON scan_assets
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

CREATE TABLE artifacts (
    digest BYTEA PRIMARY KEY,
    bytes BYTEA NOT NULL
);
REVOKE ALL ON TABLE artifacts FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE artifacts TO pqtrail_app;
CREATE TRIGGER pqtrail_append_only
    BEFORE UPDATE OR DELETE ON artifacts
    FOR EACH ROW EXECUTE FUNCTION pqtrail_reject_history_change();

RESET ROLE;
