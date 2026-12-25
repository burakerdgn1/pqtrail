package store

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
)

type consumeFunc func(ctx context.Context, st *Store, requestID string, leaf []byte, appendFn func(context.Context) (uint64, error)) error

var racePatch = []byte("patch-race")

// consumePaths are the store's ways to consume a request.
var consumePaths = []struct {
	name string
	call consumeFunc
}{
	{"Consume", func(ctx context.Context, st *Store, id string, leaf []byte, fn func(context.Context) (uint64, error)) error {
		return st.Consume(ctx, id, leaf, fn)
	}},
	{"ConsumePatch", func(ctx context.Context, st *Store, id string, leaf []byte, fn func(context.Context) (uint64, error)) error {
		return st.ConsumePatch(ctx, id, racePatch, leaf, fn)
	}},
}

type revocable struct {
	requestID  string
	approvalID string
	revocation []byte
	log        *appendLog
}

func putRevocable(t *testing.T, ctx context.Context, st *Store) revocable {
	t.Helper()
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low",
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(racePatch), Target: "repo",
		},
	}, fix.root)
	log := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	apID, err := st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[0], reqEnv, fix.root, approval.Identity{})), log.call)
	if err != nil {
		t.Fatal(err)
	}
	return revocable{
		requestID:  reqID,
		approvalID: apID,
		revocation: mustEnvelope(t, signRevocation(t, fix.keys[0], reqEnv, fix.root, approval.Identity{})),
		log:        log,
	}
}

func TestConsumeAfterCommittedRevocation(t *testing.T) {
	for _, path := range consumePaths {
		t.Run(path.name, func(t *testing.T) {
			ctx := context.Background()
			_, _, st := openReady(t, ctx)
			defer st.Close()
			r := putRevocable(t, ctx, st)
			if err := st.PutRevocation(ctx, r.approvalID, r.revocation, r.log.call); err != nil {
				t.Fatal(err)
			}
			wantRevoked(t, ctx, st, r.requestID, path.call)
		})
	}
}

// TestConsumeRevocationRace holds a revocation inside its log append while a
// consumption waits for the same advisory lock. The revocation then commits,
// so the consumption resumes with no pending row left to see.
func TestConsumeRevocationRace(t *testing.T) {
	for _, path := range consumePaths {
		t.Run(path.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			admin, _, st := openReady(t, ctx)
			defer st.Close()
			r := putRevocable(t, ctx, st)

			entered := make(chan struct{})
			release := make(chan struct{})
			revoked := make(chan error, 1)
			go func() {
				revoked <- st.PutRevocation(ctx, r.approvalID, r.revocation, func(ctx context.Context) (uint64, error) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
					return r.log.call(ctx)
				})
			}()
			select {
			case <-entered:
			case err := <-revoked:
				t.Fatalf("revocation ended before its append: %v", err)
			}

			var appends atomic.Int32
			consumed := make(chan error, 1)
			go func() {
				consumed <- path.call(ctx, st, r.requestID, []byte("leaf-late"), func(context.Context) (uint64, error) {
					appends.Add(1)
					return 90, nil
				})
			}()
			waitForConsumeLock(t, ctx, admin, r.requestID, consumed)
			close(release)
			if err := <-revoked; err != nil {
				t.Fatal(err)
			}
			if err := <-consumed; !errors.Is(err, ErrRevoked) {
				t.Errorf("consumption after a committed revocation: %v", err)
			}
			if n := appends.Load(); n != 0 {
				t.Errorf("consumption leaf appended %d times", n)
			}
			wantNoConsumption(t, ctx, st)
			if n := countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); n != 1 {
				t.Errorf("revocations %d", n)
			}
		})
	}
}

// TestRevocationWaitsForConsumption is the other order: the consumption holds
// the lock, commits first, and the revocation is still recorded after it.
func TestRevocationWaitsForConsumption(t *testing.T) {
	for _, path := range consumePaths {
		t.Run(path.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			admin, _, st := openReady(t, ctx)
			defer st.Close()
			r := putRevocable(t, ctx, st)

			entered := make(chan struct{})
			release := make(chan struct{})
			consumed := make(chan error, 1)
			go func() {
				consumed <- path.call(ctx, st, r.requestID, []byte("leaf-first"), func(ctx context.Context) (uint64, error) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
					return 80, nil
				})
			}()
			select {
			case <-entered:
			case err := <-consumed:
				t.Fatalf("consumption ended before its append: %v", err)
			}
			revoked := make(chan error, 1)
			go func() {
				revoked <- st.PutRevocation(ctx, r.approvalID, r.revocation, func(context.Context) (uint64, error) {
					return 81, nil
				})
			}()
			waitForConsumeLock(t, ctx, admin, r.requestID, revoked)
			close(release)
			if err := <-consumed; err != nil {
				t.Fatalf("consumption that held the lock: %v", err)
			}
			if err := <-revoked; err != nil {
				t.Fatalf("revocation after the consumption: %v", err)
			}
			if n := countQuery(t, ctx, st, `
SELECT count(*) FROM consumptions c JOIN revocations r USING (request_id)
WHERE c.log_index = 80 AND r.log_index = 81`); n != 1 {
				t.Fatalf("ordered rows %d", n)
			}
		})
	}
}

func wantRevoked(t *testing.T, ctx context.Context, st *Store, requestID string, consume consumeFunc) {
	t.Helper()
	calls := 0
	err := consume(ctx, st, requestID, []byte("leaf-revoked"), func(context.Context) (uint64, error) {
		calls++
		return 90, nil
	})
	if !errors.Is(err, ErrRevoked) {
		t.Errorf("consumption of a revoked request: %v", err)
	}
	if calls != 0 {
		t.Errorf("consumption leaf appended %d times", calls)
	}
	wantNoConsumption(t, ctx, st)
}

func wantNoConsumption(t *testing.T, ctx context.Context, st *Store) {
	t.Helper()
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); n != 0 {
		t.Errorf("consumptions %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending`); n != 0 {
		t.Errorf("pending consumptions %d", n)
	}
}

// waitForConsumeLock returns once a session waits for requestID's consume lock.
// pg_locks is the evidence; the poll interval does not decide the outcome.
// done reports a caller that ended instead of waiting.
func waitForConsumeLock(t *testing.T, ctx context.Context, admin, requestID string, done <-chan error) {
	t.Helper()
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(context.Background()) }()
	for {
		waiting, err := consumeLockWaiters(ctx, conn, requestID)
		if err != nil {
			t.Fatalf("no session waited for the consume lock: %v", err)
		}
		if waiting == 1 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("caller ended without waiting for the consume lock: %v", err)
		case <-time.After(2 * time.Millisecond):
		}
	}
}

func consumeLockWaiters(ctx context.Context, conn *pgx.Conn, requestID string) (int, error) {
	var n int
	err := conn.QueryRow(ctx, `
SELECT count(*)
FROM pg_locks
WHERE locktype = 'advisory' AND NOT granted AND objsubid = 2
  AND classid = hashtext('pqtrail.consume')::oid
  AND objid = hashtext($1)::oid`, requestID).Scan(&n)
	return n, err
}
