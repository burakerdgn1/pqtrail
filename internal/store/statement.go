package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

const (
	// lockStatement is held on one connection from before the pending insert
	// commits until the durable row commits or append returns. Reconcile uses
	// the same key and skips a row it cannot lock.
	lockStatement = `
SELECT pg_advisory_lock(hashtext('pqtrail.statement'), hashtext($1 || E'\x1f' || $2))`

	unlockStatement = `
SELECT pg_advisory_unlock(hashtext('pqtrail.statement'), hashtext($1 || E'\x1f' || $2))`

	tryLockStatement = `
SELECT pg_try_advisory_xact_lock(hashtext('pqtrail.statement'), hashtext($1 || E'\x1f' || $2))`

	insertRequest = `
INSERT INTO approval_requests (
    id, kind, fingerprint, action_digest, expires_at, project_id, envelope, requester
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

	insertRequestMissing = insertRequest + `
ON CONFLICT (id) DO NOTHING`

	insertApprovalSQL = `
INSERT INTO approvals (id, request_id, approver, envelope, request_digest)
VALUES ($1, $2, $3, $4, $5)`

	insertApprovalMissing = insertApprovalSQL + `
ON CONFLICT (id) DO NOTHING`

	deleteStatement = `
DELETE FROM statement_pending
WHERE kind = $1 AND subject_id = $2 AND leaf = $3`

	selectStatements = `
SELECT kind, subject_id, leaf, project_id
FROM statement_pending
ORDER BY kind, subject_id`
)

// landedStatement means the pending leaf is already in the log.
// finishStatement commits the durable row and does not append.
type landedStatement struct {
	index int64
}

func (e *landedStatement) Error() string { return "store: statement already in log" }

// finishStatement is the pending, append, commit sequence shared by request,
// approval, and revocation. durable returns nil when the row is already
// stored, and errAbsent when it is not. append runs only after pending commits.
// The same pending leaf is reconciled when a log lookup is bound: in the log,
// the durable row is committed; absent, the pending row is replaced and append
// runs once. Without a lookup, or when the lookup fails, the pending row stays
// and append is not called.
func finishStatement(
	ctx context.Context,
	s *Store,
	conn *pgx.Conn,
	kind, subject string,
	leaf []byte,
	project *string,
	appendFn func(context.Context) (uint64, error),
	durable func(context.Context, pgx.Tx) error,
	insert func(context.Context, pgx.Tx, int64) error,
) error {
	if _, err := conn.Exec(ctx, lockStatement, kind, subject); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), unlockStatement, kind, subject)
	}()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	err = durable(ctx, tx)
	_ = tx.Rollback(ctx)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errAbsent) {
		return err
	}
	if err := s.reserveStatement(ctx, conn, kind, subject, leaf, project); err != nil {
		var landed *landedStatement
		if errors.As(err, &landed) {
			return commitStatement(ctx, conn, kind, subject, leaf, landed.index, insert)
		}
		return err
	}
	logIndex, err := appendFn(ctx)
	if err != nil {
		return err
	}
	index, err := int64Index(logIndex)
	if err != nil {
		return err
	}
	return commitStatement(ctx, conn, kind, subject, leaf, index, insert)
}

func (s *Store) reserveStatement(ctx context.Context, conn *pgx.Conn, kind, subject string, leaf []byte, project *string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var current []byte
	var currentProject *string
	err = tx.QueryRow(ctx, `
SELECT leaf, project_id FROM statement_pending
WHERE kind = $1 AND subject_id = $2`, kind, subject).Scan(&current, &currentProject)
	switch {
	case err == nil && project != nil && (currentProject == nil || *currentProject != *project):
		return fmt.Errorf("%w: %s project", ErrConflict, kind)
	case err == nil && bytes.Equal(current, leaf):
		landed, err := s.settleSameLeaf(ctx, tx, kind, subject, current)
		if err != nil {
			return err
		}
		if landed != nil {
			return landed
		}
	case err == nil && samePayload(current, leaf):
		return &PendingEnvelope{Envelope: bytes.Clone(current)}
	case err == nil:
		return fmt.Errorf("%w: %s", ErrConflict, kind)
	case !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	_, err = tx.Exec(ctx, `
INSERT INTO statement_pending (kind, subject_id, leaf, project_id)
VALUES ($1, $2, $3, $4)`, kind, subject, leaf, project)
	if isUnique(err) {
		return ErrStatementPending
	}
	if isForeignKey(err) {
		return fmt.Errorf("%w: project", ErrUnknownProject)
	}
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	return nil
}

// settleSameLeaf returns a landed statement when leaf is in the log.
// It deletes the pending row when the log is readable and the leaf is absent,
// so the caller can reserve it again. A missing or failing lookup leaves the
// row in place and does not tell the caller to append.
func (s *Store) settleSameLeaf(ctx context.Context, tx pgx.Tx, kind, subject string, leaf []byte) (*landedStatement, error) {
	index, ok, err := s.findLeaf(ctx, kind, leaf)
	if err != nil {
		return nil, err
	}
	if ok {
		return &landedStatement{index: index}, nil
	}
	if _, err := tx.Exec(ctx, deleteStatement, kind, subject, leaf); err != nil {
		return nil, fmt.Errorf("store: %s: %w", kind, err)
	}
	return nil, nil
}

// findLeaf looks a pending leaf up in the log. An error, also for a store
// without a lookup, does not mean that the leaf is absent.
func (s *Store) findLeaf(ctx context.Context, kind string, leaf []byte) (int64, bool, error) {
	lookup := s.boundLog()
	if lookup == nil {
		return 0, false, ErrStatementPending
	}
	found, ok, err := lookup(ctx, leaf)
	if err != nil {
		return 0, false, fmt.Errorf("store: %s: %w", kind, err)
	}
	if !ok {
		return 0, false, nil
	}
	index, err := int64Index(found)
	return index, err == nil, err
}

func commitStatement(ctx context.Context, conn *pgx.Conn, kind, subject string, leaf []byte, index int64, insert func(context.Context, pgx.Tx, int64) error) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := insert(ctx, tx, index); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, insertLogEntry, index, logIndexLeaf(leaf), kind); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	tag, err := tx.Exec(ctx, deleteStatement, kind, subject, leaf)
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("store: %s pending missing", kind)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	return nil
}

func (s *Store) reconcileStatements(ctx context.Context, logHas func(leaf []byte) (index uint64, ok bool, err error)) error {
	type row struct {
		kind    string
		subject string
		leaf    []byte
		project *string
	}
	var batch []row
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, selectStatements)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var one row
			if err := rows.Scan(&one.kind, &one.subject, &one.leaf, &one.project); err != nil {
				return err
			}
			one.leaf = bytes.Clone(one.leaf)
			if one.project != nil {
				project := *one.project
				one.project = &project
			}
			batch = append(batch, one)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	for _, one := range batch {
		index, ok, err := logHas(one.leaf)
		if err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if err := s.reconcileStatement(ctx, one.kind, one.subject, one.leaf, one.project, index, ok); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) reconcileStatement(ctx context.Context, kind, subject string, leaf []byte, project *string, logIndex uint64, inLog bool) error {
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var locked bool
		if err := tx.QueryRow(ctx, tryLockStatement, kind, subject).Scan(&locked); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if !locked {
			return tx.Commit(ctx)
		}
		var current []byte
		var storedProject *string
		err = tx.QueryRow(ctx, `
SELECT leaf, project_id FROM statement_pending
WHERE kind = $1 AND subject_id = $2`, kind, subject).Scan(&current, &storedProject)
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		if err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if !bytes.Equal(current, leaf) {
			return tx.Commit(ctx)
		}
		if kind == KindApprovalRequest || kind == KindApproval {
			if err := parseStatementLeaf(kind, current); err != nil {
				return err
			}
		}
		if !inLog {
			if _, err := tx.Exec(ctx, deleteStatement, kind, subject, current); err != nil {
				return fmt.Errorf("store: reconcile: %w", err)
			}
			return tx.Commit(ctx)
		}
		index, err := int64Index(logIndex)
		if err != nil {
			return err
		}
		if err := restoreStatement(ctx, tx, kind, subject, current, storedProject, index); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, insertLogEntryMissing, index, logIndexLeaf(current), kind); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if _, err := tx.Exec(ctx, deleteStatement, kind, subject, current); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		return nil
	})
}

func restoreStatement(ctx context.Context, tx pgx.Tx, kind, subject string, leaf []byte, project *string, index int64) error {
	switch kind {
	case KindApprovalRequest:
		return insertApprovalRequest(ctx, tx, leaf, project, true)
	case KindApproval:
		return insertApprovalRow(ctx, tx, leaf, true)
	case KindRevocation:
		if subject == "" {
			return errors.New("store: empty request id")
		}
		if _, err := tx.Exec(ctx, insertRevocationMissing, subject, leaf, index); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("store: reconcile kind %q", kind)
	}
}

// parseStatementLeaf rejects a pending request or approval that cannot be
// read back. The caller leaves the pending row in place.
func parseStatementLeaf(kind string, leaf []byte) error {
	switch kind {
	case KindApprovalRequest:
		req, err := requestFromEnvelope(leaf)
		if err != nil {
			return err
		}
		if _, _, err := requestSubject(req); err != nil {
			return err
		}
		if _, err := time.ParseInLocation(time.DateOnly, req.Expires, time.UTC); err != nil {
			return fmt.Errorf("store: request expires: %w", err)
		}
		if req.Requester.ID == "" {
			return errors.New("store: request has no requester")
		}
		return nil
	case KindApproval:
		pred, err := approvalFromEnvelope(leaf)
		if err != nil {
			return err
		}
		if pred.Approver.ID == "" || pred.RequestDigest == "" {
			return errors.New("store: approval is incomplete")
		}
		return nil
	default:
		return fmt.Errorf("store: reconcile kind %q", kind)
	}
}

func insertApprovalRequest(ctx context.Context, tx pgx.Tx, envelope []byte, projectID *string, missing bool) error {
	req, err := requestFromEnvelope(envelope)
	if err != nil {
		return err
	}
	fingerprint, action, err := requestSubject(req)
	if err != nil {
		return err
	}
	expires, err := time.ParseInLocation(time.DateOnly, req.Expires, time.UTC)
	if err != nil {
		return fmt.Errorf("store: request expires: %w", err)
	}
	if req.Requester.ID == "" {
		return errors.New("store: request has no requester")
	}
	q := insertRequest
	if missing {
		q = insertRequestMissing
	}
	_, err = tx.Exec(ctx, q,
		envelopeID(envelope), req.Kind, fingerprint, action, expires, projectID, envelope, req.Requester.ID)
	if isForeignKey(err) {
		return fmt.Errorf("%w: project", ErrUnknownProject)
	}
	if err != nil {
		return fmt.Errorf("store: request: %w", err)
	}
	return nil
}

func insertApprovalRow(ctx context.Context, tx pgx.Tx, envelope []byte, missing bool) error {
	pred, err := approvalFromEnvelope(envelope)
	if err != nil {
		return err
	}
	if pred.Approver.ID == "" || pred.RequestDigest == "" {
		return errors.New("store: approval is incomplete")
	}
	var requestID string
	if missing {
		// Rebuild and reconcile must not abort when two envelopes share the
		// statement digest. The approval row names one request id; consumption
		// and revocation are written for every matching id after the log is read.
		requestID, err = rebuildRequestID(ctx, tx, pred.RequestDigest)
	} else {
		requestID, err = findRequest(ctx, tx, pred.RequestDigest)
	}
	if err != nil {
		return err
	}
	q := insertApprovalSQL
	if missing {
		q = insertApprovalMissing
	}
	_, err = tx.Exec(ctx, q, envelopeID(envelope), requestID, pred.Approver.ID, envelope, pred.RequestDigest)
	if err != nil {
		return fmt.Errorf("store: approval: %w", err)
	}
	return nil
}

// rebuildRequestID returns one stored id for digest. Several envelopes of the
// same statement are not a conflict on this path. Live findRequest still is.
func rebuildRequestID(ctx context.Context, tx pgx.Tx, digest string) (string, error) {
	ids, err := requestIDsByDigest(ctx, tx, digest)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", errors.New("store: approval request not stored")
	}
	sort.Strings(ids)
	return ids[0], nil
}

func requestFromEnvelope(envelope []byte) (approval.Request, error) {
	st, err := statementFromEnvelope(envelope)
	if err != nil {
		return approval.Request{}, err
	}
	if st.PredicateType != approval.PredicateRequest {
		return approval.Request{}, fmt.Errorf("store: request predicate %s", st.PredicateType)
	}
	var req approval.Request
	if err := st.DecodePredicate(&req); err != nil {
		return approval.Request{}, fmt.Errorf("store: request predicate: %w", err)
	}
	return req, nil
}

func approvalFromEnvelope(envelope []byte) (approval.Approval, error) {
	st, err := statementFromEnvelope(envelope)
	if err != nil {
		return approval.Approval{}, err
	}
	if st.PredicateType != approval.PredicateApproval {
		return approval.Approval{}, fmt.Errorf("store: approval predicate %s", st.PredicateType)
	}
	var pred approval.Approval
	if err := st.DecodePredicate(&pred); err != nil {
		return approval.Approval{}, fmt.Errorf("store: approval predicate: %w", err)
	}
	return pred, nil
}

func statementFromEnvelope(envelope []byte) (*evidence.Statement, error) {
	env, err := evidence.ParseEnvelope(bytes.Clone(envelope))
	if err != nil {
		return nil, fmt.Errorf("store: envelope: %w", err)
	}
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("store: statement: %w", err)
	}
	return st, nil
}
