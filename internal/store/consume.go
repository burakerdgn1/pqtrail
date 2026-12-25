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

	// One statement reads both tables: Reconcile moves a row from one to the
	// other, and two reads could miss it in both.
	consumptionState = `
SELECT EXISTS (
    SELECT 1 FROM consumptions WHERE request_id = $1
), (
    SELECT leaf FROM consumption_pending WHERE request_id = $1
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
// A committed or pending revocation is ErrRevoked or ErrRevocationPending.
// append's error is returned unchanged and the pending row stays.
// append returns the log index assigned to leaf. That index is stored.
//
// A call with the pending leaf finishes the call that left it: it commits the
// index the log has for the leaf, and appends only if the log does not have it.
// The same statement under other signatures or with another use id is a
// *PendingEnvelope, any other leaf ErrConsumed. After the commit every call is
// ErrConsumed. A call that finds another one at work waits up to LockWait and
// then is ErrStatementPending.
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
		// A leaf that cannot be the pending one does not wait for the lock.
		if _, err := unfinishedConsumption(ctx, conn, requestID, leaf); err != nil {
			return err
		}
		if err := waitForLock(ctx, conn, lockSession, requestID); err != nil {
			return fmt.Errorf("store: consume: %w", err)
		}
		defer func() {
			_, _ = conn.Exec(context.Background(), unlockSession, requestID)
		}()
		unfinished, err := unfinishedConsumption(ctx, conn, requestID, leaf)
		if err != nil {
			return err
		}
		if err := checkNotRevoked(ctx, conn, requestID); err != nil {
			return err
		}
		if unfinished {
			index, landed, err := s.findLeaf(ctx, KindConsumption, leaf)
			if err != nil {
				return err
			}
			if landed {
				return commitConsumption(ctx, conn, requestID, leaf, index)
			}
		} else if err := reserve(ctx, conn, requestID, leaf); err != nil {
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

// rowQuerier is a connection or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// checkNotRevoked returns ErrRevoked when a revocation of requestID is
// committed and ErrRevocationPending when one is pending. A caller that writes
// after this check holds the consume lock, which PutRevocation also holds until
// it commits. An Evaluate that ran before that lock may have missed the
// revocation.
// One statement reads both tables: Reconcile moves a pending revocation to the
// durable table without the consume lock, and two reads could miss it in both.
func checkNotRevoked(ctx context.Context, q rowQuerier, requestID string) error {
	var committed, pending bool
	err := q.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM revocations WHERE request_id = $2
), EXISTS (
    SELECT 1 FROM statement_pending
    WHERE kind = $1 AND subject_id = $2
)`, KindRevocation, requestID).Scan(&committed, &pending)
	switch {
	case err != nil:
		return fmt.Errorf("store: revocation check: %w", err)
	case committed:
		return ErrRevoked
	case pending:
		return ErrRevocationPending
	default:
		return nil
	}
}

// unfinishedConsumption reports whether leaf is pending for requestID. It is
// false without an error when the request has no consumption at all.
func unfinishedConsumption(ctx context.Context, conn *pgx.Conn, requestID string, leaf []byte) (bool, error) {
	var consumed bool
	var pending []byte
	if err := conn.QueryRow(ctx, consumptionState, requestID).Scan(&consumed, &pending); err != nil {
		return false, fmt.Errorf("store: consume: %w", err)
	}
	switch {
	case consumed:
		return false, ErrConsumed
	case pending == nil:
		return false, nil
	case bytes.Equal(pending, leaf):
		return true, nil
	case sameUse(pending, leaf):
		return false, &PendingEnvelope{Envelope: bytes.Clone(pending)}
	default:
		return false, ErrConsumed
	}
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
// It does not delete history. Running it again does not add rows. A database
// that has an entry under another index is ErrRebuildIndex and stays as it was.
//
// The log does not record that a patch was applied. Rebuild therefore counts
// every consumed apply-patch request without a claim as applied, including one
// whose consumption was already stored, for example by a backup taken before
// the apply. Applying that patch again needs a new request and new approvals.
// On a live database this also retires approvals that were consumed but not
// yet applied. A claim that already exists keeps its row and its token.
func (s *Store) Rebuild(ctx context.Context, entries []Entry) (applied int, err error) {
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var links []Entry
		seen := make(map[string]struct{}, len(entries))
		for _, e := range entries {
			// The log can hold the same bytes twice. The first entry counts.
			leaf := e.Kind + "\x00" + string(e.Leaf)
			if _, again := seen[leaf]; again {
				continue
			}
			seen[leaf] = struct{}{}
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
		if applied, err = markPatchesApplied(ctx, tx); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("store: rebuild: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return applied, nil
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
	return rebuildIndex(ctx, tx, index, leaf, e.Kind)
}

// ErrRebuildIndex means the database has a log entry under another index than
// the log's first record of it, or another entry under its index. An older
// server could store the second index of an entry that is in the log twice.
var ErrRebuildIndex = errors.New("store: rebuild: the database and the log disagree about a log index")

// rebuildIndex records where leaf is in the log. log_entries is append-only,
// so a wrong index cannot be corrected in place.
func rebuildIndex(ctx context.Context, tx pgx.Tx, index int64, leaf []byte, kind string) error {
	hash := logIndexLeaf(leaf)
	var stored int64
	var other bool
	err := tx.QueryRow(ctx, `SELECT log_index, leaf <> $1 FROM log_entries WHERE leaf = $1 OR log_index = $2 ORDER BY leaf <> $1 LIMIT 1`, hash, index).Scan(&stored, &other)
	switch {
	case err == nil && other:
		return fmt.Errorf("%w: the database has another entry than the log at index %d; nothing was changed, check that this is its log, or rebuild into an empty database", ErrRebuildIndex, index)
	case err == nil && stored != index:
		return fmt.Errorf("%w: the %s entry that is at index %d in the log has index %d in the database; nothing was changed, rebuild into an empty database", ErrRebuildIndex, kind, index, stored)
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("store: rebuild: %w", err)
	}
	if _, err := tx.Exec(ctx, insertLogEntryMissing, index, hash, kind); err != nil {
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
	return rebuildIndex(ctx, tx, index, e.Leaf, e.Kind)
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
