package store

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"database/sql"

	"github.com/jackc/pgx/v5"
)

// LogLookup reports whether leaf is already integrated in the transparency log.
// ok is false when the leaf is absent. A non-nil error means the log could not
// be read; the pending row must stay and append must not run again.
type LogLookup func(ctx context.Context, leaf []byte) (index uint64, ok bool, err error)

type logLookupSlot struct{ fn LogLookup }

// SchemaVersion is the goose version Open accepts. It matches migration 0011.
const SchemaVersion int64 = 11

// Log entry kinds. All four in-toto approval statements are stored.
const (
	KindApprovalRequest = "approval-request"
	KindApproval        = "approval"
	KindConsumption     = "consumption"
	KindRevocation      = "revocation"
)

// Entry is one statement leaf from the transparency log.
type Entry struct {
	Index     uint64
	Leaf      []byte
	Kind      string
	RequestID string
}

// Store runs queries as the application role.
// Connections are opened per call, capped at 64 in flight, so Consume can
// run concurrently without the pgx pool package.
type Store struct {
	dsn    string
	sem    chan struct{}
	lookup atomic.Value // logLookupSlot
}

func init() {
	sql.Register("pqtrail-pgx", pgDriver{})
}

// Open connects as the application role and checks the goose version.
func Open(ctx context.Context, appDSN string) (*Store, error) {
	if appDSN == "" {
		return nil, errors.New("store: empty database url")
	}
	s := &Store{dsn: appDSN, sem: make(chan struct{}, 64)}
	if err := s.checkVersion(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Close is present so callers can release the store. Connections are not kept.
func (s *Store) Close() {}

// UseLog makes a later write of the same pending envelope reconcile against
// the log. Serve sets this after the startup reconcile, before it accepts
// traffic. A nil lookup leaves a same-leaf retry as ErrStatementPending and
// does not append a second time.
func (s *Store) UseLog(fn LogLookup) {
	s.lookup.Store(logLookupSlot{fn: fn})
}

func (s *Store) boundLog() LogLookup {
	v := s.lookup.Load()
	if v == nil {
		return nil
	}
	return v.(logLookupSlot).fn
}

func (s *Store) withConn(ctx context.Context, fn func(*pgx.Conn) error) error {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.sem }()
	conn, err := pgx.Connect(ctx, s.dsn)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	return fn(conn)
}

const versionQuery = `
SELECT version_id
FROM goose_db_version
WHERE is_applied
ORDER BY version_id`

func (s *Store) checkVersion(ctx context.Context) error {
	var applied map[int64]bool
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, versionQuery)
		if err != nil {
			return err
		}
		defer rows.Close()
		applied = map[int64]bool{}
		for rows.Next() {
			var v int64
			if err := rows.Scan(&v); err != nil {
				return err
			}
			if v > 0 {
				applied[v] = true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return fmt.Errorf("store: schema version: %w", err)
	}
	if !appliedSchema(applied) {
		return fmt.Errorf("store: goose version is not %d", SchemaVersion)
	}
	return nil
}

func appliedSchema(applied map[int64]bool) bool {
	if int64(len(applied)) != SchemaVersion {
		return false
	}
	for v := int64(1); v <= SchemaVersion; v++ {
		if !applied[v] {
			return false
		}
	}
	return true
}
