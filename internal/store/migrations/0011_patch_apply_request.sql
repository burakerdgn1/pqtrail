-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- A request is consumed once, but each of its approvals has its own id. The
-- approval_id key alone let a second approval write the same patch again.
-- One request now has at most one row, whichever approval claimed it.
LOCK TABLE patch_applies IN ACCESS EXCLUSIVE MODE;

-- Rows that recorded no request id take it from their approval. The
-- append-only trigger is off only for this statement and this transaction.
ALTER TABLE patch_applies DISABLE TRIGGER pqtrail_append_only;
UPDATE patch_applies p
SET request_id = a.request_id
FROM approvals a
WHERE a.id = p.approval_id AND p.request_id = '';
ALTER TABLE patch_applies ENABLE TRIGGER pqtrail_append_only;

-- Rows that break the rule stop the migration. They are history: an operator
-- has to look at them, so nothing is merged or deleted here.
-- +goose StatementBegin
DO $do$
DECLARE
    bad TEXT;
BEGIN
    SELECT string_agg(approval_id, ', ' ORDER BY approval_id) INTO bad
    FROM patch_applies
    WHERE request_id = '';
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'pqtrail: patch_applies has no request id for approval(s) %', bad;
    END IF;

    SELECT string_agg(p.approval_id, ', ' ORDER BY p.approval_id) INTO bad
    FROM patch_applies p
    JOIN approvals a ON a.id = p.approval_id
    WHERE a.request_id <> p.request_id;
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'pqtrail: patch_applies request id does not match approval(s) %', bad;
    END IF;

    SELECT string_agg(request_id, ', ' ORDER BY request_id) INTO bad
    FROM (
        SELECT request_id FROM patch_applies GROUP BY request_id HAVING count(*) > 1
    ) twice;
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'pqtrail: request(s) applied more than once: %', bad;
    END IF;
END;
$do$;
-- +goose StatementEnd

ALTER TABLE patch_applies
    ADD CONSTRAINT patch_applies_request_id_key UNIQUE (request_id),
    ADD CONSTRAINT patch_applies_request_id_check CHECK (request_id <> '');

SET LOCAL ROLE NONE;

-- +goose Down
SET LOCAL ROLE pqtrail_migrate;

-- Request ids filled in by Up stay: they are correct and version 10 allows them.
ALTER TABLE patch_applies
    DROP CONSTRAINT patch_applies_request_id_check,
    DROP CONSTRAINT patch_applies_request_id_key;

SET LOCAL ROLE NONE;
