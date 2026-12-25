package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// actionApplyPatch is the signed action type that allows one patch apply.
const actionApplyPatch = "apply-patch"

// ConsumePatch consumes requestID only when the stored action digest equals
// BindPatch(patch). A changed patch is approval.ErrParameters and does not
// consume. A second use is ErrConsumed. append runs only after those checks.
func (s *Store) ConsumePatch(
	ctx context.Context,
	requestID string,
	patch []byte,
	leaf []byte,
	appendFn func(context.Context) (uint64, error),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if requestID == "" {
		return errors.New("store: empty request id")
	}
	if len(leaf) == 0 {
		return errors.New("store: empty leaf")
	}
	if appendFn == nil {
		return errors.New("store: nil append")
	}
	if err := s.matchStoredPatch(ctx, requestID, patch); err != nil {
		return err
	}
	return s.Consume(ctx, requestID, leaf, appendFn)
}

// ApplyPatchAllowed reports whether requestID has a committed consumption
// whose stored action digest still matches patch. The gate returns allow or
// deny; it does not write files. A pending consumption is not enough.
func (s *Store) ApplyPatchAllowed(ctx context.Context, requestID string, patch []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if requestID == "" {
		return errors.New("store: empty request id")
	}
	if err := s.matchStoredPatch(ctx, requestID, patch); err != nil {
		return err
	}
	consumed, err := s.committedConsumption(ctx, requestID)
	if err != nil {
		return err
	}
	if !consumed {
		return fmt.Errorf("%w: %s", approval.ErrNotConsumed, requestID)
	}
	return nil
}

// ApplyApprovedPatch reports whether approvalID names a consumed action
// approval whose stored digest still matches patch, whose signed action type
// is apply-patch, and whose signed target equals target. The gate does not
// write files. A missing approval, an unconsumed request, a changed patch,
// another action type, or another target is refused. A request that was
// already claimed is ErrPatchApplied, whichever of its approvals claimed it.
// So is a request that Rebuild counted as applied. A committed revocation is
// ErrRevoked and a pending one, whose leaf may already be in the log, is
// ErrRevocationPending.
func (s *Store) ApplyApprovedPatch(ctx context.Context, approvalID string, patch []byte, target string, when time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if approvalID == "" {
		return errors.New("store: empty approval id")
	}
	if target == "" {
		return errors.New("store: empty action target")
	}
	if when.IsZero() {
		return errors.New("store: no evidence time")
	}
	requestID, _, kind, digest, ok, err := s.LoadApproval(ctx, approvalID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("store: approval not stored")
	}
	if kind != approval.KindAction {
		return fmt.Errorf("store: request kind %q", kind)
	}
	if digest != approval.BindPatch(patch) {
		return fmt.Errorf("%w: patch", approval.ErrParameters)
	}
	if err := s.matchSignedAction(ctx, requestID, patch, target); err != nil {
		return err
	}
	if err := s.evaluateActionApproval(ctx, requestID, when); err != nil {
		return err
	}
	applied, err := s.patchApplied(ctx, requestID)
	if err != nil {
		return err
	}
	if applied {
		return fmt.Errorf("%w: %s", ErrPatchApplied, requestID)
	}
	if err := s.ApplyPatchAllowed(ctx, requestID, patch); err != nil {
		return err
	}
	return s.refuseRevoked(ctx, requestID)
}

// RecheckApplyApproved repeats the apply checks after the approval has been
// claimed. A claimed approval may still be written once by the caller that
// holds the claim token returned by ClaimPatchApply. The claim must be of
// this approval and of its request; a sibling approval does not inherit it.
// The store keeps only the SHA-256 of that token. The last check is for a
// revocation, committed or pending, so one that started after the claim is
// refused here. Call it right before the write: a revocation that starts after
// it returns is not seen.
func (s *Store) RecheckApplyApproved(ctx context.Context, approvalID string, patch []byte, target string, when time.Time, token string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if approvalID == "" {
		return errors.New("store: empty approval id")
	}
	if target == "" {
		return errors.New("store: empty action target")
	}
	if when.IsZero() {
		return errors.New("store: no evidence time")
	}
	requestID, _, kind, digest, ok, err := s.LoadApproval(ctx, approvalID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("store: approval not stored")
	}
	if kind != approval.KindAction {
		return fmt.Errorf("store: request kind %q", kind)
	}
	if digest != approval.BindPatch(patch) {
		return fmt.Errorf("%w: patch", approval.ErrParameters)
	}
	if err := s.matchSignedAction(ctx, requestID, patch, target); err != nil {
		return err
	}
	if err := s.evaluateActionApproval(ctx, requestID, when); err != nil {
		return err
	}
	held, claimed, err := s.claimToken(ctx, approvalID, requestID)
	if err != nil {
		return err
	}
	if !claimed {
		return fmt.Errorf("store: approval %s is not claimed", approvalID)
	}
	if token == "" || held == "" || subtle.ConstantTimeCompare([]byte(claimTokenHash(token)), []byte(held)) != 1 {
		return fmt.Errorf("store: approval %s claim token mismatch", approvalID)
	}
	if err := s.ApplyPatchAllowed(ctx, requestID, patch); err != nil {
		return err
	}
	return s.refuseRevoked(ctx, requestID)
}

// ClaimPatchApply reserves the request behind approvalID before the target is
// written. The request must already have a committed consumption. A request is
// claimed once: a second claim, under this approval or another approval of the
// same request, is ErrPatchApplied. The unique constraints decide between
// parallel claims. The row is append-only. A failed write still consumes the
// reservation. The returned token is required by RecheckApplyApproved.
// Only its SHA-256 is stored.
//
// A revoked request is ErrRevoked, one with a pending revocation is
// ErrRevocationPending, and neither writes a row. The check and the insert run
// under the consume lock, which PutRevocation holds from before its pending
// row until it commits, so a revocation cannot start between them. The wait
// for that lock ends when ctx is cancelled.
func (s *Store) ClaimPatchApply(ctx context.Context, approvalID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if approvalID == "" {
		return "", errors.New("store: empty approval id")
	}
	requestID, _, kind, _, ok, err := s.LoadApproval(ctx, approvalID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("store: approval not stored")
	}
	if kind != approval.KindAction {
		return "", fmt.Errorf("store: request kind %q", kind)
	}
	consumed, err := s.committedConsumption(ctx, requestID)
	if err != nil {
		return "", err
	}
	if !consumed {
		return "", fmt.Errorf("%w: %s", approval.ErrNotConsumed, requestID)
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("store: claim token: %w", err)
	}
	token := hex.EncodeToString(raw[:])
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		return insertClaim(ctx, conn, approvalID, requestID, claimTokenHash(token))
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// insertClaim writes the claim row unless requestID is revoked.
func insertClaim(ctx context.Context, conn *pgx.Conn, approvalID, requestID, tokenHash string) error {
	// A revocation that is already visible is refused without waiting for the
	// lock, which its PutRevocation may hold during a slow append.
	if err := checkNotRevoked(ctx, conn, requestID); err != nil {
		return err
	}
	// Read committed: the check after the lock must see what its last holder
	// committed, not a snapshot from before the wait.
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return fmt.Errorf("store: patch apply: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, lockConsume, requestID); err != nil {
		return fmt.Errorf("store: patch apply: %w", err)
	}
	if err := checkNotRevoked(ctx, tx, requestID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, $2, $3, $4)`, approvalID, requestID, time.Now().UTC(), tokenHash)
	if isUnique(err) {
		return fmt.Errorf("%w: %s", ErrPatchApplied, requestID)
	}
	if err != nil {
		return fmt.Errorf("store: patch apply: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: patch apply: %w", err)
	}
	return nil
}

// ConsumptionLeaf returns the log entry that consumed requestID and its index
// in the log. ok is false when the request is not consumed.
func (s *Store) ConsumptionLeaf(ctx context.Context, requestID string) (leaf []byte, index uint64, ok bool, err error) {
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		qerr := conn.QueryRow(ctx, `SELECT leaf, log_index FROM consumptions WHERE request_id = $1`, requestID).Scan(&leaf, &index)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: consumption: %w", qerr)
		}
		ok = true
		return nil
	})
	return leaf, index, ok, err
}

// refuseRevoked is checkNotRevoked without the consume lock. PutRevocation
// commits its pending row before it appends, so a revocation that may be in
// the log is always visible here.
func (s *Store) refuseRevoked(ctx context.Context, requestID string) error {
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		return checkNotRevoked(ctx, conn, requestID)
	})
}

func claimTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// claimToken returns the token hash of the claim approvalID holds on requestID.
// ok is false when there is no such claim.
func (s *Store) claimToken(ctx context.Context, approvalID, requestID string) (hash string, ok bool, err error) {
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		qerr := conn.QueryRow(ctx, `
SELECT claim_token FROM patch_applies
WHERE approval_id = $1 AND request_id = $2`, approvalID, requestID).Scan(&hash)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: patch apply: %w", qerr)
		}
		ok = true
		return nil
	})
	return hash, ok, err
}

// patchApplied reports whether any approval of requestID has claimed the apply.
func (s *Store) patchApplied(ctx context.Context, requestID string) (bool, error) {
	var taken bool
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		if qerr := conn.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM patch_applies WHERE request_id = $1
)`, requestID).Scan(&taken); qerr != nil {
			return fmt.Errorf("store: patch apply: %w", qerr)
		}
		return nil
	})
	return taken, err
}

// markPatchesApplied gives every consumed apply-patch request that has no
// claim a patch_applies row, so none of its approvals can be applied. The row
// is keyed by the request, because the approval may be missing or be added by
// a later rebuild. "rebuild:" is not a possible approval id, and the empty
// token hash is one RecheckApplyApproved never accepts. applied_at is the time
// of the rebuild; the real apply time, if there was one, is not known. The
// result is how many requests got a row now.
func markPatchesApplied(ctx context.Context, tx pgx.Tx) (int, error) {
	rows, err := tx.Query(ctx, `
SELECT r.id, r.envelope
FROM approval_requests r
JOIN consumptions c ON c.request_id = r.id
WHERE r.kind = $1 AND r.envelope IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM patch_applies p WHERE p.request_id = r.id)
ORDER BY r.id`, approval.KindAction)
	if err != nil {
		return 0, fmt.Errorf("store: rebuild: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		var envelope []byte
		if err := rows.Scan(&id, &envelope); err != nil {
			return 0, fmt.Errorf("store: rebuild: %w", err)
		}
		req, err := requestFromEnvelope(envelope)
		if err != nil {
			return 0, fmt.Errorf("store: rebuild: request %s: %w", id, err)
		}
		if req.Action != nil && req.Action.Type == actionApplyPatch {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store: rebuild: %w", err)
	}
	marked := 0
	for _, id := range ids {
		// A claim that commits meanwhile wins and stays as it is.
		tag, err := tx.Exec(ctx, `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, $2, $3, '')
ON CONFLICT DO NOTHING`, "rebuild:"+id, id, time.Now().UTC())
		if err != nil {
			return 0, fmt.Errorf("store: rebuild: %w", err)
		}
		marked += int(tag.RowsAffected())
	}
	return marked, nil
}

func (s *Store) evaluateActionApproval(ctx context.Context, requestID string, when time.Time) error {
	reqRaw, apprRaw, revRaw, ok, err := s.DecisionInputs(ctx, requestID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("store: approval request not stored")
	}
	reqEnv, err := evidence.ParseEnvelope(reqRaw)
	if err != nil {
		return fmt.Errorf("store: request envelope: %w", err)
	}
	approvals := make([]*evidence.Envelope, 0, len(apprRaw))
	for _, raw := range apprRaw {
		env, err := evidence.ParseEnvelope(raw)
		if err != nil {
			return fmt.Errorf("store: approval envelope: %w", err)
		}
		approvals = append(approvals, env)
	}
	var revs []*evidence.Envelope
	if len(revRaw) > 0 {
		rev, err := evidence.ParseEnvelope(revRaw)
		if err != nil {
			return fmt.Errorf("store: revocation envelope: %w", err)
		}
		revs = []*evidence.Envelope{rev}
	}
	var doc *trust.Document
	var digest string
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		doc, digest, err = currentTrust(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	out, err := approval.Evaluate(approval.Input{
		Trust:       doc,
		TrustDigest: digest,
		Time:        when,
		Requests:    []*evidence.Envelope{reqEnv},
		Approvals:   approvals,
		Revocations: revs,
	})
	if err != nil {
		return fmt.Errorf("store: evaluate: %w", err)
	}
	if len(out) != 1 {
		return errors.New("store: evaluate produced no outcome")
	}
	switch out[0].Status {
	case approval.StatusAccepted, approval.StatusConsumed:
		return nil
	case approval.StatusRevoked:
		return fmt.Errorf("%w: %s", ErrRevoked, requestID)
	default:
		return fmt.Errorf("store: approval status %s", out[0].Status)
	}
}

func (s *Store) matchSignedAction(ctx context.Context, requestID string, patch []byte, target string) error {
	raw, _, _, ok, err := s.DecisionInputs(ctx, requestID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("store: approval request not stored")
	}
	req, err := requestFromEnvelope(raw)
	if err != nil {
		return err
	}
	if req.Action == nil {
		return errors.New("store: action request has no action")
	}
	if req.Action.Type != actionApplyPatch {
		return fmt.Errorf("store: action type %q", req.Action.Type)
	}
	if req.Action.Target != target {
		return fmt.Errorf("store: action target %q", req.Action.Target)
	}
	if err := approval.CheckPatch(*req.Action, patch); err != nil {
		return err
	}
	return nil
}

func (s *Store) matchStoredPatch(ctx context.Context, requestID string, patch []byte) error {
	kind, digest, ok, err := s.loadRequestAction(ctx, requestID)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("store: approval request not stored")
	}
	if kind != approval.KindAction {
		return fmt.Errorf("store: request kind %q", kind)
	}
	if digest != approval.BindPatch(patch) {
		return fmt.Errorf("%w: patch", approval.ErrParameters)
	}
	return nil
}

func (s *Store) loadRequestAction(ctx context.Context, requestID string) (kind, parametersDigest string, ok bool, err error) {
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		var action []byte
		qerr := conn.QueryRow(ctx, `
SELECT kind, action_digest
FROM approval_requests
WHERE id = $1`, requestID).Scan(&kind, &action)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: request: %w", qerr)
		}
		switch kind {
		case approval.KindRiskAcceptance:
			if action != nil {
				return errors.New("store: risk-acceptance has an action digest")
			}
		case approval.KindAction:
			if len(action) != sha256.Size {
				return fmt.Errorf("store: action digest length %d", len(action))
			}
			parametersDigest = "sha256:" + hex.EncodeToString(action)
		default:
			return fmt.Errorf("store: request kind %q", kind)
		}
		ok = true
		return nil
	})
	if err != nil {
		return "", "", false, err
	}
	return kind, parametersDigest, ok, nil
}

func (s *Store) committedConsumption(ctx context.Context, requestID string) (bool, error) {
	var taken bool
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		if qerr := conn.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM consumptions WHERE request_id = $1
)`, requestID).Scan(&taken); qerr != nil {
			return fmt.Errorf("store: consume: %w", qerr)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return taken, nil
}
