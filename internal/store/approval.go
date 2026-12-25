package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	json "encoding/json/v2"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// PutRequest stores one verified approval-request envelope under projectID.
// id is the hex SHA-256 of the canonical envelope. The same bytes return that
// id and do not append again. The same statement under other signatures is a
// *PendingEnvelope while it is pending, and ErrConflict once it is stored.
// appendFn runs only after a pending row commits and returns the log index of
// envelope.
func (s *Store) PutRequest(ctx context.Context, projectID string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if appendFn == nil {
		return "", errors.New("store: nil append")
	}
	if projectID == "" || len(envelope) == 0 {
		return "", errors.New("store: incomplete request")
	}
	envelope = bytes.Clone(envelope)
	id := envelopeID(envelope)
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		return withPayloadLock(ctx, conn, KindApprovalRequest, envelope, func() error {
			idempotent, err := verifyRequest(ctx, conn, id, projectID, envelope)
			if err != nil || idempotent {
				return err
			}
			return finishStatement(ctx, s, conn, KindApprovalRequest, id, envelope, &projectID, appendFn,
				func(ctx context.Context, tx pgx.Tx) error {
					return matchRequest(ctx, tx, id, projectID, envelope)
				},
				func(ctx context.Context, tx pgx.Tx, _ int64) error {
					err := insertApprovalRequest(ctx, tx, envelope, &projectID, false)
					if isUnique(err) {
						return matchRequest(ctx, tx, id, projectID, envelope)
					}
					return err
				},
			)
		})
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// verifyRequest checks the envelope before a pending slot is taken.
// idempotent is true when this envelope is already stored for projectID.
func verifyRequest(ctx context.Context, conn *pgx.Conn, id, projectID string, envelope []byte) (bool, error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("store: request: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	switch err := matchRequest(ctx, tx, id, projectID, envelope); {
	case err == nil:
		return true, nil
	case !errors.Is(err, errAbsent):
		return false, err
	}
	env, doc, digest, err := openHuman(ctx, tx, envelope)
	if err != nil {
		return false, err
	}
	req, _, err := approval.OpenRequest(env, doc)
	if err != nil {
		return false, fmt.Errorf("store: request: %w", err)
	}
	if err := sameTrust(req.TrustDigest, digest, "request"); err != nil {
		return false, err
	}
	if _, _, err := requestSubject(req); err != nil {
		return false, err
	}
	if _, err := time.ParseInLocation(time.DateOnly, req.Expires, time.UTC); err != nil {
		return false, fmt.Errorf("store: request expires: %w", err)
	}
	if err := otherPending(ctx, tx, KindApprovalRequest, envelope); err != nil {
		return false, err
	}
	ids, err := requestIDsByDigest(ctx, tx, evidence.DigestOf(env.Payload))
	if err != nil {
		return false, err
	}
	if len(ids) > 0 {
		return false, fmt.Errorf("%w: request digest", ErrConflict)
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM projects WHERE id = $1`, projectID).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("%w: %s", ErrUnknownProject, projectID)
		}
		return false, fmt.Errorf("store: request: %w", err)
	}
	return false, nil
}

// PutApproval stores one verified approval envelope for requestID.
// requestID is the approval_requests primary key named by the path.
// The envelope's request digest must resolve to that same id.
// id is the hex SHA-256 of the canonical envelope. The same bytes return that
// id and do not append again. The same statement under other signatures is a
// *PendingEnvelope while it is pending; once it is stored, its id is returned
// and nothing is appended. appendFn runs only after a pending row commits.
func (s *Store) PutApproval(ctx context.Context, requestID string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if appendFn == nil {
		return "", errors.New("store: nil append")
	}
	if requestID == "" || len(envelope) == 0 {
		return "", errors.New("store: incomplete approval")
	}
	envelope = bytes.Clone(envelope)
	id := envelopeID(envelope)
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		return withPayloadLock(ctx, conn, KindApproval, envelope, func() error {
			stored, err := verifyApproval(ctx, conn, id, requestID, envelope)
			if err != nil {
				return err
			}
			if stored != "" {
				id = stored
				return nil
			}
			return finishStatement(ctx, s, conn, KindApproval, id, envelope, nil, appendFn,
				func(ctx context.Context, tx pgx.Tx) error {
					if err := matchApproval(ctx, tx, id, envelope); err != nil {
						return err
					}
					return approvalForRequest(ctx, tx, id, requestID)
				},
				func(ctx context.Context, tx pgx.Tx, _ int64) error {
					err := insertApprovalRow(ctx, tx, envelope, false)
					if isUnique(err) {
						if err := matchApproval(ctx, tx, id, envelope); err != nil {
							return err
						}
						return approvalForRequest(ctx, tx, id, requestID)
					}
					return err
				},
			)
		})
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// verifyApproval checks the envelope before a pending slot is taken.
// The returned id is of the stored approval with the same statement, or empty.
func verifyApproval(ctx context.Context, conn *pgx.Conn, id, requestID string, envelope []byte) (string, error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("store: approval: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	switch err := matchApproval(ctx, tx, id, envelope); {
	case err == nil:
		if err := approvalForRequest(ctx, tx, id, requestID); err != nil {
			return "", err
		}
		return id, nil
	case !errors.Is(err, errAbsent):
		return "", err
	}
	env, doc, digest, err := openHuman(ctx, tx, envelope)
	if err != nil {
		return "", err
	}
	pred, _, err := approval.OpenApproval(env, doc)
	if err != nil {
		return "", fmt.Errorf("store: approval: %w", err)
	}
	if err := sameTrust(pred.TrustDigest, digest, "approval"); err != nil {
		return "", err
	}
	found, err := findRequest(ctx, tx, pred.RequestDigest)
	if err != nil {
		return "", err
	}
	if found != requestID {
		return "", fmt.Errorf("%w: approval", ErrTarget)
	}
	if err := otherPending(ctx, tx, KindApproval, envelope); err != nil {
		return "", err
	}
	return sameApproval(ctx, tx, requestID, pred.Approver.ID, envelope)
}

// sameApproval returns the id of a stored approval with the statement of
// envelope, whatever its signatures. It is empty when there is none.
func sameApproval(ctx context.Context, tx pgx.Tx, requestID, approver string, envelope []byte) (string, error) {
	rows, err := tx.Query(ctx, `
SELECT id, envelope FROM approvals
WHERE request_id = $1 AND approver = $2
ORDER BY id`, requestID, approver)
	if err != nil {
		return "", fmt.Errorf("store: approval: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return "", fmt.Errorf("store: approval: %w", err)
		}
		if samePayload(raw, envelope) {
			return id, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("store: approval: %w", err)
	}
	return "", nil
}

// PutRevocation stores one verified revocation of the request behind approvalID
// and appends it to the log. The envelope's request digest must be that
// approval's request. An under-powered signer is refused before a pending
// slot is taken and before append. appendFn returns the log index of envelope
// and runs only after the pending row commits. A consumed request is still recorded.
// A pending revocation with the same statement but other signatures is a
// *PendingEnvelope. While a consumption of the request is being logged, the call
// waits up to LockWait and then is ErrStatementPending: nothing was appended.
func (s *Store) PutRevocation(ctx context.Context, approvalID string, envelope []byte, appendFn func(context.Context) (uint64, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if approvalID == "" || len(envelope) == 0 || appendFn == nil {
		return errors.New("store: incomplete revocation")
	}
	envelope = bytes.Clone(envelope)
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		requestID, err := verifyRevocation(ctx, conn, approvalID, envelope)
		if err != nil {
			return err
		}
		// The consume lock is held until this revocation commits or append
		// returns, so Consume cannot append while the pending row exists and
		// ClaimPatchApply cannot claim between its check and its insert.
		if err := waitForLock(ctx, conn, lockSession, requestID); err != nil {
			return fmt.Errorf("store: revocation: %w", err)
		}
		defer func() {
			_, _ = conn.Exec(context.Background(), unlockSession, requestID)
		}()
		return finishStatement(ctx, s, conn, KindRevocation, requestID, envelope, nil, appendFn,
			func(ctx context.Context, tx pgx.Tx) error {
				var taken bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revocations WHERE request_id = $1)`, requestID).Scan(&taken); err != nil {
					return fmt.Errorf("store: revocation: %w", err)
				}
				if taken {
					return fmt.Errorf("%w: revocation", ErrConflict)
				}
				return errAbsent
			},
			func(ctx context.Context, tx pgx.Tx, index int64) error {
				_, err := tx.Exec(ctx, `
INSERT INTO revocations (request_id, leaf, log_index)
VALUES ($1, $2, $3)`, requestID, envelope, index)
				if isUnique(err) {
					return fmt.Errorf("%w: revocation", ErrConflict)
				}
				if err != nil {
					return fmt.Errorf("store: revocation: %w", err)
				}
				return nil
			},
		)
	})
}

// verifyRevocation checks the envelope before a pending slot is taken.
// The returned id is the approval_requests primary key.
func verifyRevocation(ctx context.Context, conn *pgx.Conn, approvalID string, envelope []byte) (string, error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	env, doc, digest, err := openHuman(ctx, tx, envelope)
	if err != nil {
		return "", err
	}
	pred, _, err := approval.OpenRevocation(env, doc)
	if err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	if err := sameTrust(pred.TrustDigest, digest, "revocation"); err != nil {
		return "", err
	}
	requestID, err := revocationTarget(ctx, tx, approvalID, pred.RequestDigest)
	if err != nil {
		return "", err
	}
	var reqRaw []byte
	if err := tx.QueryRow(ctx, `SELECT envelope FROM approval_requests WHERE id = $1`, requestID).Scan(&reqRaw); err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	reqEnv, err := evidence.ParseEnvelope(bytes.Clone(reqRaw))
	if err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	allowed, err := approval.MayRevoke(doc, reqEnv, env)
	if err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	if !allowed {
		return "", ErrRevocationDenied
	}
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM revocations WHERE request_id = $1)`, requestID).Scan(&taken); err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	if taken {
		return "", fmt.Errorf("%w: revocation", ErrConflict)
	}
	return requestID, nil
}

// PutTrust stores one verified trust envelope. version is the document version.
func (s *Store) PutTrust(ctx context.Context, root string, envelope []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if root == "" || len(envelope) == 0 {
		return 0, errors.New("store: incomplete trust")
	}
	envelope = bytes.Clone(envelope)
	var version int
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: trust: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		stored, err := trustEnvelopes(ctx, tx)
		if err != nil {
			return err
		}
		for i, raw := range stored {
			if !bytes.Equal(raw, envelope) {
				continue
			}
			if err := trust.VerifyChain(stored, root); err != nil {
				return fmt.Errorf("store: trust: %w", err)
			}
			version = i + 1
			return commitTx(ctx, tx, "trust")
		}
		payload, doc, err := parseTrustEnvelope(envelope)
		if err != nil {
			return err
		}
		if doc.Version != len(stored)+1 {
			if doc.Version <= len(stored) {
				return fmt.Errorf("%w: version %d", trust.ErrForkedVersion, doc.Version)
			}
			return fmt.Errorf("%w: version %d", trust.ErrSkippedVersion, doc.Version)
		}
		chain := make([][]byte, 0, len(stored)+1)
		chain = append(chain, stored...)
		chain = append(chain, envelope)
		if err := trust.VerifyChain(chain, root); err != nil {
			return fmt.Errorf("store: trust: %w", err)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO trust_versions (version, digest, envelope)
VALUES ($1, $2, $3)`, doc.Version, trustPayloadDigest(payload), envelope); err != nil {
			if isUnique(err) {
				return fmt.Errorf("%w: trust version", ErrConflict)
			}
			return fmt.Errorf("store: trust: %w", err)
		}
		version = doc.Version
		return commitTx(ctx, tx, "trust")
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

// CurrentTrust returns the newest stored trust envelope.
// ok is false when the store has none.
func (s *Store) CurrentTrust(ctx context.Context) (version int, envelope []byte, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, false, err
	}
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		var raw []byte
		qerr := conn.QueryRow(ctx, `
SELECT version, envelope
FROM trust_versions
ORDER BY version DESC
LIMIT 1`).Scan(&version, &raw)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: trust: %w", qerr)
		}
		envelope = bytes.Clone(raw)
		ok = true
		return nil
	})
	if err != nil {
		return 0, nil, false, err
	}
	return version, envelope, ok, nil
}

// LoadApproval returns the request behind an approval id.
// requestID is the approval_requests primary key (the envelope hash).
// requestDigest is the statement digest the consumption predicate must carry.
// parametersDigest is empty for a risk-acceptance request.
// ok is false when the approval is unknown.
func (s *Store) LoadApproval(ctx context.Context, approvalID string) (requestID, requestDigest, kind, parametersDigest string, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", "", "", false, err
	}
	if approvalID == "" {
		return "", "", "", "", false, errors.New("store: empty approval id")
	}
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		var action []byte
		var digest *string
		qerr := conn.QueryRow(ctx, `
SELECT a.request_id, a.request_digest, r.kind, r.action_digest
FROM approvals a
JOIN approval_requests r ON r.id = a.request_id
WHERE a.id = $1`, approvalID).Scan(&requestID, &digest, &kind, &action)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: approval: %w", qerr)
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
		if digest == nil || *digest == "" {
			return errors.New("store: approval has no request digest")
		}
		requestDigest = *digest
		ok = true
		return nil
	})
	if err != nil {
		return "", "", "", "", false, err
	}
	return requestID, requestDigest, kind, parametersDigest, ok, nil
}

// DecisionInputs returns the envelopes Evaluate needs for requestID.
// revocation is nil when the request has no revocation row.
// ok is false when the request is unknown.
func (s *Store) DecisionInputs(ctx context.Context, requestID string) (request []byte, approvals [][]byte, revocation []byte, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, false, err
	}
	if requestID == "" {
		return nil, nil, nil, false, errors.New("store: empty request id")
	}
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		var raw []byte
		qerr := conn.QueryRow(ctx, `SELECT envelope FROM approval_requests WHERE id = $1`, requestID).Scan(&raw)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: decision: %w", qerr)
		}
		if len(raw) == 0 {
			return errors.New("store: request has no envelope")
		}
		request = bytes.Clone(raw)
		rows, qerr := conn.Query(ctx, `SELECT envelope FROM approvals WHERE request_id = $1 ORDER BY id`, requestID)
		if qerr != nil {
			return fmt.Errorf("store: decision: %w", qerr)
		}
		defer rows.Close()
		for rows.Next() {
			var one []byte
			if err := rows.Scan(&one); err != nil {
				return fmt.Errorf("store: decision: %w", err)
			}
			approvals = append(approvals, bytes.Clone(one))
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("store: decision: %w", err)
		}
		var rev []byte
		qerr = conn.QueryRow(ctx, `SELECT leaf FROM revocations WHERE request_id = $1`, requestID).Scan(&rev)
		if errors.Is(qerr, pgx.ErrNoRows) {
			ok = true
			return nil
		}
		if qerr != nil {
			return fmt.Errorf("store: decision: %w", qerr)
		}
		revocation = bytes.Clone(rev)
		ok = true
		return nil
	})
	if err != nil {
		return nil, nil, nil, false, err
	}
	return request, approvals, revocation, ok, nil
}

// ProjectForApprovalRequest returns the project stored with the request.
// ok is false when the id is unknown or has no project.
func (s *Store) ProjectForApprovalRequest(ctx context.Context, requestID string) (string, bool, error) {
	return s.projectQuery(ctx, `
SELECT project_id FROM approval_requests
WHERE id = $1 AND project_id IS NOT NULL`, requestID)
}

// ProjectForApproval returns the project of the request behind the approval.
// ok is false when the approval is unknown or the request has no project.
func (s *Store) ProjectForApproval(ctx context.Context, approvalID string) (string, bool, error) {
	return s.projectQuery(ctx, `
SELECT r.project_id
FROM approvals a
JOIN approval_requests r ON r.id = a.request_id
WHERE a.id = $1 AND r.project_id IS NOT NULL`, approvalID)
}

func (s *Store) projectQuery(ctx context.Context, query, id string) (string, bool, error) {
	if id == "" {
		return "", false, errors.New("store: empty id")
	}
	var projectID string
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		return conn.QueryRow(ctx, query, id).Scan(&projectID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: approval project: %w", err)
	}
	return projectID, true, nil
}

// errAbsent means the idempotency lookup found no row.
var errAbsent = errors.New("store: absent")

func envelopeID(envelope []byte) string {
	sum := sha256.Sum256(envelope)
	return hex.EncodeToString(sum[:])
}

// trustPayloadDigest is the raw SHA-256 of a trust payload. trust.Digest
// prints those bytes with a sha256: prefix. The trust root is that digest
// of version 1.
func trustPayloadDigest(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return append([]byte(nil), sum[:]...)
}

func sameTrust(got, want, what string) error {
	if got != want {
		return fmt.Errorf("%w: %s", approval.ErrTrustMismatch, what)
	}
	return nil
}

func commitTx(ctx context.Context, tx pgx.Tx, what string) error {
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	return nil
}

func openHuman(ctx context.Context, tx pgx.Tx, envelope []byte) (*evidence.Envelope, *trust.Document, string, error) {
	env, err := evidence.ParseEnvelope(envelope)
	if err != nil {
		return nil, nil, "", fmt.Errorf("store: envelope: %w", err)
	}
	doc, digest, err := currentTrust(ctx, tx)
	if err != nil {
		return nil, nil, "", err
	}
	return env, doc, digest, nil
}

func currentTrust(ctx context.Context, tx pgx.Tx) (*trust.Document, string, error) {
	stored, err := trustEnvelopes(ctx, tx)
	if err != nil {
		return nil, "", err
	}
	if len(stored) == 0 {
		return nil, "", errors.New("store: no trust document")
	}
	payload, doc, err := parseTrustEnvelope(stored[len(stored)-1])
	if err != nil {
		return nil, "", err
	}
	return doc, trust.Digest(payload), nil
}

// parseTrustEnvelope reads a trust DSSE envelope. evidence.ParseEnvelope
// rejects more than eight signatures; a trust file can have more approvers
// than that, and trust.VerifyChain is what accepts the signature set.
func parseTrustEnvelope(raw []byte) ([]byte, *trust.Document, error) {
	if len(raw) == 0 || len(raw) > 4<<20 {
		return nil, nil, fmt.Errorf("%w: envelope size", trust.ErrMalformed)
	}
	var env evidence.Envelope
	if err := json.Unmarshal(raw, &env, json.RejectUnknownMembers(true)); err != nil {
		return nil, nil, fmt.Errorf("store: trust: %w", err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("store: trust: %w", err)
	}
	return env.Payload, doc, nil
}

func trustEnvelopes(ctx context.Context, tx pgx.Tx) ([][]byte, error) {
	rows, err := tx.Query(ctx, `SELECT version, envelope FROM trust_versions ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("store: trust: %w", err)
	}
	defer rows.Close()
	var out [][]byte
	expect := 1
	for rows.Next() {
		var version int
		var raw []byte
		if err := rows.Scan(&version, &raw); err != nil {
			return nil, fmt.Errorf("store: trust: %w", err)
		}
		if version != expect {
			return nil, fmt.Errorf("%w: version %d", trust.ErrSkippedVersion, version)
		}
		expect++
		out = append(out, bytes.Clone(raw))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: trust: %w", err)
	}
	return out, nil
}

func matchRequest(ctx context.Context, tx pgx.Tx, id, projectID string, envelope []byte) error {
	var project *string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT project_id, envelope FROM approval_requests WHERE id = $1`, id).Scan(&project, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return errAbsent
	}
	if err != nil {
		return fmt.Errorf("store: request: %w", err)
	}
	got := ""
	if project != nil {
		got = *project
	}
	if got != projectID || !bytes.Equal(raw, envelope) {
		return fmt.Errorf("%w: request", ErrConflict)
	}
	return nil
}

func matchApproval(ctx context.Context, tx pgx.Tx, id string, envelope []byte) error {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT envelope FROM approvals WHERE id = $1`, id).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return errAbsent
	}
	if err != nil {
		return fmt.Errorf("store: approval: %w", err)
	}
	if !bytes.Equal(raw, envelope) {
		return fmt.Errorf("%w: approval", ErrConflict)
	}
	return nil
}

func approvalForRequest(ctx context.Context, tx pgx.Tx, approvalID, requestID string) error {
	var got string
	err := tx.QueryRow(ctx, `SELECT request_id FROM approvals WHERE id = $1`, approvalID).Scan(&got)
	if err != nil {
		return fmt.Errorf("store: approval: %w", err)
	}
	if got != requestID {
		return fmt.Errorf("%w: approval", ErrTarget)
	}
	return nil
}

// revocationTarget returns the request id behind approvalID when the
// revocation digest names that same request.
func revocationTarget(ctx context.Context, tx pgx.Tx, approvalID, requestDigest string) (string, error) {
	var requestID string
	var stored *string
	err := tx.QueryRow(ctx, `SELECT request_id, request_digest FROM approvals WHERE id = $1`, approvalID).Scan(&requestID, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: revocation", ErrTarget)
	}
	if err != nil {
		return "", fmt.Errorf("store: revocation: %w", err)
	}
	found, err := findRequest(ctx, tx, requestDigest)
	if err != nil {
		return "", err
	}
	if stored == nil || *stored != requestDigest || found != requestID {
		return "", fmt.Errorf("%w: revocation", ErrTarget)
	}
	return requestID, nil
}

// findRequest returns the stored request whose statement payload hashes to
// digest. digest is the predicate RequestDigest ("sha256:" + hex). The
// request primary key is the envelope hash, so the payload digest is not a
// column. Two stored envelopes with that digest are a conflict: live callers
// do not pick one.
func findRequest(ctx context.Context, tx pgx.Tx, digest string) (string, error) {
	found, err := requestIDsByDigest(ctx, tx, digest)
	if err != nil {
		return "", err
	}
	switch len(found) {
	case 0:
		return "", errors.New("store: approval request not stored")
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("%w: request digest", ErrConflict)
	}
}

// requestIDsByDigest lists every approval_requests id whose statement payload
// hashes to digest. Rebuild writes one consumption per id. PutRequest rejects
// a second envelope before a pending row when the list is already non-empty.
func requestIDsByDigest(ctx context.Context, tx pgx.Tx, digest string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id, envelope FROM approval_requests`)
	if err != nil {
		return nil, fmt.Errorf("store: request: %w", err)
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("store: request: %w", err)
		}
		env, err := evidence.ParseEnvelope(bytes.Clone(raw))
		if err != nil {
			return nil, fmt.Errorf("store: request: %w", err)
		}
		if evidence.DigestOf(env.Payload) != digest {
			continue
		}
		found = append(found, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: request: %w", err)
	}
	return found, nil
}

func requestSubject(req approval.Request) (fingerprint, action any, err error) {
	switch req.Kind {
	case approval.KindRiskAcceptance:
		return req.Fingerprint, nil, nil
	case approval.KindAction:
		if req.Action == nil {
			return nil, nil, errors.New("store: action request has no action")
		}
		raw, err := rawDigest(req.Action.ParametersDigest)
		if err != nil {
			return nil, nil, fmt.Errorf("store: action digest: %w", err)
		}
		return nil, raw, nil
	default:
		return nil, nil, fmt.Errorf("store: request kind %q", req.Kind)
	}
}

func isForeignKey(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}
