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
// another action type, or another target is refused.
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
	applied, err := s.patchApplied(ctx, approvalID)
	if err != nil {
		return err
	}
	if applied {
		return fmt.Errorf("store: approval %s already applied", approvalID)
	}
	return s.ApplyPatchAllowed(ctx, requestID, patch)
}

// RecheckApplyApproved repeats the apply checks after the approval has been
// claimed. A claimed approval may still be written once by the caller that
// holds the claim token returned by ClaimPatchApply. The store keeps only
// the SHA-256 of that token.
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
	applied, err := s.patchApplied(ctx, approvalID)
	if err != nil {
		return err
	}
	if !applied {
		return fmt.Errorf("store: approval %s is not claimed", approvalID)
	}
	held, err := s.claimToken(ctx, approvalID)
	if err != nil {
		return err
	}
	if token == "" || held == "" || subtle.ConstantTimeCompare([]byte(claimTokenHash(token)), []byte(held)) != 1 {
		return fmt.Errorf("store: approval %s claim token mismatch", approvalID)
	}
	return s.ApplyPatchAllowed(ctx, requestID, patch)
}

// ClaimPatchApply reserves approvalID before the target is written. The
// approval must already have a committed consumption. A second claim is
// refused. The row is append-only. A failed write still consumes the
// reservation. The returned token is required by RecheckApplyApproved.
// Only its SHA-256 is stored.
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
		_, qerr := conn.Exec(ctx, `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, $2, $3, $4)`, approvalID, requestID, time.Now().UTC(), claimTokenHash(token))
		if qerr != nil {
			return fmt.Errorf("store: patch apply: %w", qerr)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func claimTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) claimToken(ctx context.Context, approvalID string) (string, error) {
	var token string
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		qerr := conn.QueryRow(ctx, `
SELECT claim_token FROM patch_applies WHERE approval_id = $1`, approvalID).Scan(&token)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: patch apply: %w", qerr)
		}
		return nil
	})
	return token, err
}

func (s *Store) patchApplied(ctx context.Context, approvalID string) (bool, error) {
	var taken bool
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		if qerr := conn.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM patch_applies WHERE approval_id = $1
)`, approvalID).Scan(&taken); qerr != nil {
			return fmt.Errorf("store: patch apply: %w", qerr)
		}
		return nil
	})
	return taken, err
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
	if req.Action.Type != "apply-patch" {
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
