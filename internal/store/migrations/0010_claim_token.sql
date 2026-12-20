-- +goose Up
SET LOCAL ROLE pqtrail_migrate;

-- The claim token hash binds RecheckApplyApproved to the caller that reserved
-- the approval. The process token is not stored. The table stays append-only.
ALTER TABLE patch_applies ADD COLUMN claim_token TEXT NOT NULL DEFAULT '';
ALTER TABLE patch_applies ALTER COLUMN claim_token DROP DEFAULT;

SET LOCAL ROLE NONE;
