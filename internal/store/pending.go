package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

// PendingEnvelope means an earlier write of the same statement did not finish
// and may be in the log, under other signatures. A consumption may also differ
// in its use id, which every signing chooses anew. Nothing was appended. The
// caller finishes it by making the same call with Envelope instead of its own.
// To a caller that does not, it is ErrStatementPending.
type PendingEnvelope struct {
	Envelope []byte
}

func (e *PendingEnvelope) Error() string {
	return "store: statement pending under other signatures"
}

func (e *PendingEnvelope) Unwrap() error { return ErrStatementPending }

// ML-DSA signatures are randomized: signing a statement again gives another
// envelope, and so another id. This lock is on the statement. It is held from
// before the check for an earlier envelope until the write ends, so that two
// envelopes of one statement cannot both be appended.
const (
	lockPayload = `
SELECT pg_advisory_lock(hashtext('pqtrail.payload'), hashtext($1 || E'\x1f' || $2))`

	unlockPayload = `
SELECT pg_advisory_unlock(hashtext('pqtrail.payload'), hashtext($1 || E'\x1f' || $2))`
)

// LockWait is how long a call waits for another call with the same statement or
// request. The other one may be in its append, which can take much longer. One
// request to the API can wait twice: again with the envelope it found pending.
const LockWait = 2 * time.Second

// waitForLock runs lock, which takes a session lock, for at most LockWait.
// After that the statement is ErrStatementPending: nothing was appended.
func waitForLock(ctx context.Context, conn *pgx.Conn, lock string, args ...any) error {
	const setLimit = `SELECT set_config('lock_timeout', $1, false)`
	if _, err := conn.Exec(ctx, setLimit, strconv.FormatInt(LockWait.Milliseconds(), 10)); err != nil {
		return err
	}
	_, err := conn.Exec(ctx, lock, args...)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "55P03" { // lock_not_available
		return ErrStatementPending
	}
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, setLimit, "0")
	return err
}

func withPayloadLock(ctx context.Context, conn *pgx.Conn, kind string, envelope []byte, fn func() error) error {
	env, err := evidence.ParseEnvelope(bytes.Clone(envelope))
	if err != nil {
		return fmt.Errorf("store: envelope: %w", err)
	}
	digest := evidence.DigestOf(env.Payload)
	if err := waitForLock(ctx, conn, lockPayload, kind, digest); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), unlockPayload, kind, digest)
	}()
	return fn()
}

// otherPending returns a *PendingEnvelope when the statement of envelope is
// pending under other signatures.
func otherPending(ctx context.Context, tx pgx.Tx, kind string, envelope []byte) error {
	rows, err := tx.Query(ctx, `SELECT leaf FROM statement_pending WHERE kind = $1 ORDER BY subject_id`, kind)
	if err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	defer rows.Close()
	for rows.Next() {
		var leaf []byte
		if err := rows.Scan(&leaf); err != nil {
			return fmt.Errorf("store: %s: %w", kind, err)
		}
		if !bytes.Equal(leaf, envelope) && samePayload(leaf, envelope) {
			return &PendingEnvelope{Envelope: bytes.Clone(leaf)}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: %s: %w", kind, err)
	}
	return nil
}

// samePayload reports whether a and b are envelopes of one statement.
func samePayload(a, b []byte) bool {
	x, err := evidence.ParseEnvelope(bytes.Clone(a))
	if err != nil {
		return false
	}
	y, err := evidence.ParseEnvelope(bytes.Clone(b))
	return err == nil && x.PayloadType == y.PayloadType && bytes.Equal(x.Payload, y.Payload)
}

// sameUse reports whether next is the pending consumption sent again: the same
// statement apart from the use id.
func sameUse(pending, next []byte) bool {
	p, err := evidence.ParseEnvelope(bytes.Clone(pending))
	if err != nil {
		return false
	}
	n, err := evidence.ParseEnvelope(bytes.Clone(next))
	return err == nil && approval.SameUse(p, n)
}
