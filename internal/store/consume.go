package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/transparency-dev/merkle/rfc6962"
)

const (
	// lockSession is held on one connection from before the pending insert
	// commits until the consumption commits or append returns. Reconcile uses
	// the same key and skips a row it cannot lock, so it cannot delete a
	// pending request while append is still running.
	lockSession = `
SELECT pg_advisory_lock(hashtext('pqtrail.consume'), hashtext($1))`

	unlockSession = `
SELECT pg_advisory_unlock(hashtext('pqtrail.consume'), hashtext($1))`

	tryLockConsume = `
SELECT pg_try_advisory_xact_lock(hashtext('pqtrail.consume'), hashtext($1))`

	lockConsume = `
SELECT pg_advisory_xact_lock(hashtext('pqtrail.consume'), hashtext($1))`

	requestTaken = `
SELECT EXISTS (
    SELECT 1 FROM consumption_pending WHERE request_id = $1
) OR EXISTS (
    SELECT 1 FROM consumptions WHERE request_id = $1
)`

	insertPending = `
INSERT INTO consumption_pending (request_id, leaf)
SELECT $1, $2
WHERE NOT EXISTS (
    SELECT 1 FROM consumptions WHERE request_id = $1
)`

	insertConsumption = `
INSERT INTO consumptions (request_id, leaf, log_index)
VALUES ($1, $2, $3)`

	insertConsumptionMissing = `
INSERT INTO consumptions (request_id, leaf, log_index)
VALUES ($1, $2, $3)
ON CONFLICT (request_id) DO NOTHING`

	insertLogEntry = `
INSERT INTO log_entries (log_index, leaf, kind, state)
VALUES ($1, $2, $3, 'committed')`

	insertLogEntryMissing = `
INSERT INTO log_entries (log_index, leaf, kind, state)
VALUES ($1, $2, $3, 'committed')
ON CONFLICT (log_index) DO NOTHING`

	deletePending = `
DELETE FROM consumption_pending
WHERE request_id = $1 AND leaf = $2`

	insertRevocationMissing = `
INSERT INTO revocations (request_id, leaf, log_index)
VALUES ($1, $2, $3)
ON CONFLICT (request_id) DO NOTHING`

	selectPending = `
SELECT request_id, leaf
FROM consumption_pending
ORDER BY request_id`
)

// Consume records one use of requestID.
//
// The pending insert commits before append, so a crash leaves a row that
// Reconcile can compare with the log. A unique violation is ErrConsumed.
// append's error is returned unchanged and the pending row stays.
// append returns the log index assigned to leaf. That index is stored.
func (s *Store) Consume(
	ctx context.Context,
	requestID string,
	leaf []byte,
	append func(ctx context.Context) (uint64, error),
) error {
	if requestID == "" {
		return errors.New("store: empty request id")
	}
	if len(leaf) == 0 {
		return errors.New("store: empty leaf")
	}
	if append == nil {
		return errors.New("store: nil append")
	}
	leaf = bytes.Clone(leaf)
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		taken, err := alreadyConsumed(ctx, conn, requestID)
		if err != nil {
			return err
		}
		if taken {
			return ErrConsumed
		}
		if _, err := conn.Exec(ctx, lockSession, requestID); err != nil {
			return fmt.Errorf("store: consume: %w", err)
		}
		defer func() {
			_, _ = conn.Exec(context.Background(), unlockSession, requestID)
		}()
		taken, err = alreadyConsumed(ctx, conn, requestID)
		if err != nil {
			return err
		}
		if taken {
			return ErrConsumed
		}
		blocked, err := revocationBlocks(ctx, conn, requestID)
		if err != nil {
			return err
		}
		if blocked {
			return ErrRevocationPending
		}
		if err := reserve(ctx, conn, requestID, leaf); err != nil {
			return err
		}
		logIndex, err := append(ctx)
		if err != nil {
			return err
		}
		index, err := int64Index(logIndex)
		if err != nil {
			return err
		}
		return commitConsumption(ctx, conn, requestID, leaf, index)
	})
}

// revocationBlocks reports a pending revocation of requestID.
// A committed revocation is left to Evaluate. This stops Consume from
// appending while the revocation slot is taken and the revocations table
// is still empty.
func revocationBlocks(ctx context.Context, conn *pgx.Conn, requestID string) (bool, error) {
	var pending bool
	err := conn.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM statement_pending
    WHERE kind = $1 AND subject_id = $2
)`, KindRevocation, requestID).Scan(&pending)
	if err != nil {
		return false, fmt.Errorf("store: consume: %w", err)
	}
	return pending, nil
}

func alreadyConsumed(ctx context.Context, conn *pgx.Conn, requestID string) (bool, error) {
	var taken bool
	if err := conn.QueryRow(ctx, requestTaken, requestID).Scan(&taken); err != nil {
		return false, fmt.Errorf("store: consume: %w", err)
	}
	return taken, nil
}

func reserve(ctx context.Context, conn *pgx.Conn, requestID string, leaf []byte) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: pending: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, lockConsume, requestID); err != nil {
		return fmt.Errorf("store: pending: %w", err)
	}
	tag, err := tx.Exec(ctx, insertPending, requestID, leaf)
	if err != nil {
		if isUnique(err) {
			return ErrConsumed
		}
		return fmt.Errorf("store: pending: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrConsumed
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: pending: %w", err)
	}
	return nil
}

func commitConsumption(ctx context.Context, conn *pgx.Conn, requestID string, leaf []byte, index int64) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: consume: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, lockConsume, requestID); err != nil {
		return fmt.Errorf("store: consume: %w", err)
	}
	if _, err := tx.Exec(ctx, insertConsumption, requestID, leaf, index); err != nil {
		if isUnique(err) {
			return ErrConsumed
		}
		return fmt.Errorf("store: consume: %w", err)
	}
	if _, err := tx.Exec(ctx, insertLogEntry, index, logIndexLeaf(leaf), KindConsumption); err != nil {
		return fmt.Errorf("store: consume: %w", err)
	}
	if _, err := tx.Exec(ctx, deletePending, requestID, leaf); err != nil {
		return fmt.Errorf("store: consume: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: consume: %w", err)
	}
	return nil
}

// Reconcile compares consumption_pending and statement_pending with the log.
// A leaf logHas reports is inserted into the durable table when missing, then
// the pending row is deleted. A leaf logHas does not report is deleted.
// A lookup error leaves every pending row in place. A row whose advisory lock
// is still held is left pending. A pending request or approval whose envelope
// cannot be parsed is an error and is not deleted.
func (s *Store) Reconcile(ctx context.Context, logHas func(leaf []byte) (index uint64, ok bool, err error)) error {
	if logHas == nil {
		return errors.New("store: nil log lookup")
	}
	type pending struct {
		id   string
		leaf []byte
	}
	var batch []pending
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, selectPending)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row pending
			if err := rows.Scan(&row.id, &row.leaf); err != nil {
				return err
			}
			row.leaf = bytes.Clone(row.leaf)
			batch = append(batch, row)
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	for _, row := range batch {
		index, ok, err := logHas(row.leaf)
		if err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		if err := s.reconcileOne(ctx, row.id, row.leaf, index, ok); err != nil {
			return err
		}
	}
	return s.reconcileStatements(ctx, logHas)
}

func (s *Store) reconcileOne(ctx context.Context, requestID string, leaf []byte, logIndex uint64, inLog bool) error {
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		return reconcileTx(ctx, conn, requestID, leaf, logIndex, inLog)
	})
}

func reconcileTx(ctx context.Context, conn *pgx.Conn, requestID string, leaf []byte, logIndex uint64, inLog bool) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked bool
	if err := tx.QueryRow(ctx, tryLockConsume, requestID).Scan(&locked); err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	if !locked {
		return tx.Commit(ctx)
	}
	var current []byte
	err = tx.QueryRow(ctx, `SELECT leaf FROM consumption_pending WHERE request_id = $1`, requestID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return tx.Commit(ctx)
	}
	if err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	if !bytes.Equal(current, leaf) {
		return tx.Commit(ctx)
	}
	if !inLog {
		if _, err := tx.Exec(ctx, deletePending, requestID, leaf); err != nil {
			return fmt.Errorf("store: reconcile: %w", err)
		}
		return tx.Commit(ctx)
	}
	index, err := int64Index(logIndex)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, insertConsumptionMissing, requestID, leaf, index); err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	if _, err := tx.Exec(ctx, insertLogEntryMissing, index, logIndexLeaf(leaf), KindConsumption); err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	if _, err := tx.Exec(ctx, deletePending, requestID, leaf); err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: reconcile: %w", err)
	}
	return nil
}

// Rebuild inserts statement rows that are missing.
// It does not delete history. Running it again does not add rows.
func (s *Store) Rebuild(ctx context.Context, entries []Entry) error {
	return s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var links []Entry
		for _, e := range entries {
			if e.Kind == KindConsumption || e.Kind == KindRevocation {
				if err := rebuildLogOnly(ctx, tx, e); err != nil {
					return err
				}
				links = append(links, e)
				continue
			}
			if err := rebuildOne(ctx, tx, e); err != nil {
				return err
			}
		}
		// Consumptions and revocations are applied after every request is
		// stored. A second signature that follows the consumption leaf still
		// receives that consumption, and an approval between two signatures
		// does not roll the rebuild back.
		for _, e := range links {
			if err := rebuildLink(ctx, tx, e); err != nil {
				return err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
		return nil
	})
}

func rebuildOne(ctx context.Context, tx pgx.Tx, e Entry) error {
	if len(e.Leaf) == 0 {
		return errors.New("store: empty leaf")
	}
	index, err := int64Index(e.Index)
	if err != nil {
		return err
	}
	leaf := bytes.Clone(e.Leaf)
	switch e.Kind {
	case KindApprovalRequest:
		if err := insertApprovalRequest(ctx, tx, leaf, nil, true); err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
	case KindApproval:
		if err := insertApprovalRow(ctx, tx, leaf, true); err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
	default:
		return fmt.Errorf("store: rebuild kind %q", e.Kind)
	}
	if _, err := tx.Exec(ctx, insertLogEntryMissing, index, logIndexLeaf(leaf), e.Kind); err != nil {
		return fmt.Errorf("store: rebuild: %w", err)
	}
	return nil
}

// rebuildLogOnly records the log index of a consumption or revocation.
// The row that names a request is written later, once every request leaf
// in this rebuild has been stored.
func rebuildLogOnly(ctx context.Context, tx pgx.Tx, e Entry) error {
	if len(e.Leaf) == 0 {
		return errors.New("store: empty leaf")
	}
	if e.RequestID == "" {
		return errors.New("store: empty request id")
	}
	index, err := int64Index(e.Index)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, insertLogEntryMissing, index, logIndexLeaf(e.Leaf), e.Kind); err != nil {
		return fmt.Errorf("store: rebuild: %w", err)
	}
	return nil
}

// rebuildLink writes one consumption or revocation for every request whose
// statement digest matches. Live Consume still refuses an ambiguous digest.
func rebuildLink(ctx context.Context, tx pgx.Tx, e Entry) error {
	index, err := int64Index(e.Index)
	if err != nil {
		return err
	}
	ids, err := storedRequestID(ctx, tx, e.RequestID)
	if err != nil {
		return err
	}
	q := insertConsumptionMissing
	if e.Kind == KindRevocation {
		q = insertRevocationMissing
	}
	leaf := bytes.Clone(e.Leaf)
	for _, requestID := range ids {
		if _, err := tx.Exec(ctx, q, requestID, leaf, index); err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
	}
	return nil
}

// storedRequestID keeps an envelope id as a one-element list. A log predicate
// carries the statement digest ("sha256:" + hex), which is not the
// approval_requests primary key. Rebuild maps that digest to every stored
// request id so a consumption is not dropped when two signatures share it.
func storedRequestID(ctx context.Context, tx pgx.Tx, id string) ([]string, error) {
	if !strings.HasPrefix(id, "sha256:") {
		return []string{id}, nil
	}
	found, err := requestIDsByDigest(ctx, tx, id)
	if err != nil {
		return nil, fmt.Errorf("store: rebuild: %w", err)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("store: rebuild: %w", errors.New("store: approval request not stored"))
	}
	return found, nil
}

// logIndexLeaf is the RFC 6962 leaf hash. log_entries.leaf is unique in a
// btree, which cannot hold an ML-DSA envelope. The consumption row keeps
// the envelope itself.
func logIndexLeaf(leaf []byte) []byte {
	return rfc6962.DefaultHasher.HashLeaf(leaf)
}

func int64Index(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, errors.New("store: log index overflows int64")
	}
	return int64(v), nil //nolint:gosec // bounded by MaxInt64 above
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
