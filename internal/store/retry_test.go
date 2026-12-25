package store

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

var errAppend = errors.New("append failed")

// signConsumption signs with an approver key: the store does not look at who
// signed. Each call gives other signatures of the same statement.
func signConsumption(t *testing.T, fix trustFixture, what string) []byte {
	t.Helper()
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest:    evidence.DigestOf([]byte("request")),
		ParametersDigest: evidence.DigestOf([]byte(what)),
		TrustDigest:      fix.root,
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(fix.keys[0].signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return mustEnvelope(t, env)
}

func logWith(leaf []byte, index uint64) LogLookup {
	return func(_ context.Context, got []byte) (uint64, bool, error) {
		return index, leaf != nil && bytes.Equal(got, leaf), nil
	}
}

func wantPending(t *testing.T, err error, envelope []byte) {
	t.Helper()
	var pending *PendingEnvelope
	if !errors.As(err, &pending) || !bytes.Equal(pending.Envelope, envelope) || !errors.Is(err, ErrStatementPending) {
		t.Errorf("%v, want the pending envelope", err)
	}
}

func TestConsumeFinishesAFailedAppend(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	none := func(t *testing.T) func(context.Context) (uint64, error) {
		return func(context.Context) (uint64, error) {
			t.Error("appended")
			return 99, nil
		}
	}
	fail := func(t *testing.T, id string, first []byte) {
		t.Helper()
		if err := st.Consume(ctx, id, first, (&appendLog{fail: errAppend}).call); !errors.Is(err, errAppend) {
			t.Fatalf("first call: %v", err)
		}
	}
	pending := func(t *testing.T, id string, want int) {
		t.Helper()
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumption_pending WHERE request_id = '`+id+`'`); n != want {
			t.Errorf("%d pending rows, want %d", n, want)
		}
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions WHERE request_id = '`+id+`'`); n != 1-want {
			t.Errorf("%d consumptions, want %d", n, 1-want)
		}
	}

	t.Run("not in the log", func(t *testing.T) {
		first, again, other := signConsumption(t, fix, "v1"), signConsumption(t, fix, "v1"), signConsumption(t, fix, "v2")
		if bytes.Equal(first, again) {
			t.Fatal("signing again gave the same bytes")
		}
		st.UseLog(logWith(nil, 0))
		fail(t, "absent", first)
		wantPending(t, st.Consume(ctx, "absent", again, none(t)), first)
		pending(t, "absent", 1)
		log := &appendLog{ok: 9}
		if err := st.Consume(ctx, "absent", first, log.call); err != nil || log.calls != 1 {
			t.Errorf("retry: %d appends, %v", log.calls, err)
		}
		pending(t, "absent", 0)
		for _, leaf := range [][]byte{first, again, other} {
			if err := st.Consume(ctx, "absent", leaf, none(t)); !errors.Is(err, ErrConsumed) {
				t.Errorf("after the commit: %v, want ErrConsumed", err)
			}
		}
	})
	t.Run("in the log", func(t *testing.T) {
		first := signConsumption(t, fix, "in the log")
		st.UseLog(logWith(first, 20))
		fail(t, "landed", first)
		if err := st.Consume(ctx, "landed", first, none(t)); err != nil {
			t.Error(err)
		}
		pending(t, "landed", 0)
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions c JOIN log_entries l USING (log_index)
WHERE c.request_id = 'landed' AND c.log_index = 20 AND l.kind = 'consumption'`); n != 1 {
			t.Errorf("%d rows with the index of the log, want 1", n)
		}
	})
	t.Run("log not readable", func(t *testing.T) {
		first := signConsumption(t, fix, "log not readable")
		unreadable := errors.New("log unreadable")
		st.UseLog(func(context.Context, []byte) (uint64, bool, error) { return 0, false, unreadable })
		fail(t, "unread", first)
		if err := st.Consume(ctx, "unread", first, none(t)); !errors.Is(err, unreadable) {
			t.Error(err)
		}
		st.UseLog(nil)
		if err := st.Consume(ctx, "unread", first, none(t)); !errors.Is(err, ErrStatementPending) {
			t.Errorf("without a lookup: %v", err)
		}
		pending(t, "unread", 1)
	})
	t.Run("other statement", func(t *testing.T) {
		first, other := signConsumption(t, fix, "one"), signConsumption(t, fix, "two")
		st.UseLog(logWith(first, 30))
		fail(t, "other", first)
		if err := st.Consume(ctx, "other", other, none(t)); !errors.Is(err, ErrConsumed) {
			t.Error(err)
		}
		pending(t, "other", 1)
	})
	t.Run("many retries", func(t *testing.T) {
		first := signConsumption(t, fix, "many retries")
		st.UseLog(logWith(nil, 0))
		fail(t, "many", first)
		log := make(chan struct{}, 20)
		errs := make([]error, 20)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				errs[i] = st.Consume(ctx, "many", first, func(context.Context) (uint64, error) {
					log <- struct{}{}
					return 40, nil
				})
			})
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if !errors.Is(err, ErrConsumed) {
				t.Error(err)
			}
		}
		if ok != 1 || len(log) != 1 {
			t.Errorf("%d retries succeeded with %d appends, want one of each", ok, len(log))
		}
		pending(t, "many", 0)
	})
}

// A retry that comes while the first call still appends waits for it. It
// finishes the consumption only if the first call did not.
func TestConsumeRetryWaitsForTheFirstCall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	for id, firstErr := range map[string]error{"first-fails": errAppend, "first-commits": nil} {
		t.Run(id, func(t *testing.T) {
			leaf := signConsumption(t, fix, id)
			st.UseLog(logWith(leaf, 50))
			index := uint64(50)
			if firstErr == nil {
				index = 51
			}
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				done <- st.Consume(ctx, id, leaf, func(context.Context) (uint64, error) {
					close(entered)
					<-release
					return index, firstErr
				})
			}()
			<-entered
			retried := make(chan error, 1)
			go func() {
				retried <- st.Consume(ctx, id, leaf, func(context.Context) (uint64, error) {
					t.Error("the retry appended")
					return 0, nil
				})
			}()
			waitForConsumeLock(t, ctx, admin, id, retried)
			close(release)
			if err := <-done; !errors.Is(err, firstErr) {
				t.Errorf("first call: %v", err)
			}
			var want error
			if firstErr == nil {
				want = ErrConsumed
			}
			if err := <-retried; !errors.Is(err, want) {
				t.Errorf("retry: %v, want %v", err, want)
			}
		})
	}
}

// The consumption is in the log, its commit failed, and the approval is revoked
// before the retry.
func TestConsumeRetryAfterRevocation(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	r := putRevocable(t, ctx, st)
	leaf := signConsumption(t, newTrustFixture(t), "v1")
	if err := st.Consume(ctx, r.requestID, leaf, (&appendLog{fail: errAppend}).call); !errors.Is(err, errAppend) {
		t.Fatal(err)
	}
	if err := st.PutRevocation(ctx, r.approvalID, r.revocation, r.log.call); err != nil {
		t.Fatal(err)
	}
	st.UseLog(logWith(leaf, 60))
	if err := st.Consume(ctx, r.requestID, leaf, r.log.call); !errors.Is(err, ErrRevoked) || r.log.calls != 3 {
		t.Errorf("%d appends, %v, want ErrRevoked", r.log.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); n != 0 {
		t.Errorf("consumptions %d", n)
	}
}

// Signing a statement again gives another envelope and another id. While the
// first one is pending, the second is not appended next to it.
func TestStatementSignedAgain(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	for _, id := range []string{"p1", "p2"} {
		if err := st.CreateProject(ctx, id, id); err != nil {
			t.Fatal(err)
		}
	}
	putTrust(t, ctx, st, fix)
	st.UseLog(logWith(nil, 0))
	log := &appendLog{}
	failed := &appendLog{fail: errAppend}

	request := approval.Request{Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-again")), Severity: "low"}
	reqEnv := signRequest(t, fix.keys[0], request, fix.root)
	req, reqAgain := mustEnvelope(t, reqEnv), mustEnvelope(t, signRequest(t, fix.keys[0], request, fix.root))
	if _, err := st.PutRequest(ctx, "p1", req, failed.call); !errors.Is(err, errAppend) {
		t.Fatal(err)
	}
	_, err := st.PutRequest(ctx, "p1", reqAgain, log.call)
	wantPending(t, err, req)
	if _, err := st.PutRequest(ctx, "p2", req, log.call); !errors.Is(err, ErrConflict) || log.calls != 0 {
		t.Errorf("pending for another project: %d appends, %v, want ErrConflict", log.calls, err)
	}
	reqID, err := st.PutRequest(ctx, "p1", req, log.call)
	if err != nil || log.calls != 1 {
		t.Fatalf("request: %d appends, %v", log.calls, err)
	}

	sign := func() []byte {
		return mustEnvelope(t, signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
	}
	appr := sign()
	if _, err := st.PutApproval(ctx, reqID, appr, failed.call); !errors.Is(err, errAppend) {
		t.Fatal(err)
	}
	_, err = st.PutApproval(ctx, reqID, sign(), log.call)
	wantPending(t, err, appr)
	apID, err := st.PutApproval(ctx, reqID, appr, log.call)
	if err != nil || log.calls != 2 {
		t.Fatalf("approval: %d appends, %v", log.calls, err)
	}
	// The answer to the approval was lost.
	if id, err := st.PutApproval(ctx, reqID, sign(), log.call); err != nil || id != apID || log.calls != 2 {
		t.Errorf("stored approval signed again: id %s, %d appends, %v, want %s and 2", id, log.calls, err, apID)
	}
	// Another approver's approval is another statement.
	if _, err := st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[2], reqEnv, fix.root, approval.Identity{})), log.call); err != nil || log.calls != 3 {
		t.Errorf("second approver: %d appends, %v", log.calls, err)
	}

	revoke := func() []byte {
		return mustEnvelope(t, signRevocation(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
	}
	rev := revoke()
	if err := st.PutRevocation(ctx, apID, rev, failed.call); !errors.Is(err, errAppend) {
		t.Fatal(err)
	}
	wantPending(t, st.PutRevocation(ctx, apID, revoke(), log.call), rev)
	if err := st.PutRevocation(ctx, apID, rev, log.call); err != nil || log.calls != 4 {
		t.Errorf("revocation: %d appends, %v", log.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Errorf("pending %d", n)
	}
}

// Two envelopes of one statement that arrive together are appended once.
func TestStatementSignedAgainAtOnce(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-at-once")), Severity: "low",
	}, fix.root)
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), (&appendLog{}).call)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	appends := make(chan struct{}, n)
	ids := make(chan string, n)
	var wg sync.WaitGroup
	for range n {
		env := mustEnvelope(t, signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
		wg.Go(func() {
			id, err := st.PutApproval(ctx, reqID, env, func(context.Context) (uint64, error) {
				appends <- struct{}{}
				time.Sleep(20 * time.Millisecond)
				return 70, nil
			})
			if err != nil {
				t.Error(err)
			}
			ids <- id
		})
	}
	wg.Wait()
	close(ids)
	first := <-ids
	for id := range ids {
		if id != first {
			t.Errorf("ids %s and %s, want one", first, id)
		}
	}
	if len(appends) != 1 {
		t.Errorf("%d appends, want 1", len(appends))
	}
}

// A client does not wait for another one's append as long as that may take: its
// answer would come too late, and it would hold a slot of the store.
func TestRetryDoesNotWaitWithoutLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	leaf := signConsumption(t, newTrustFixture(t), "slow")
	st.UseLog(logWith(leaf, 80))
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- st.Consume(ctx, "slow", leaf, func(context.Context) (uint64, error) {
			close(entered)
			<-release
			return 80, nil
		})
	}()
	<-entered
	timer := time.AfterFunc(2*LockWait, func() { close(release) })
	err := st.Consume(ctx, "slow", leaf, func(context.Context) (uint64, error) {
		t.Error("the retry appended")
		return 0, nil
	})
	if !errors.Is(err, ErrStatementPending) {
		t.Errorf("retry: %v, want ErrStatementPending", err)
	}
	if !timer.Stop() {
		t.Error("the retry waited until the first call ended")
	} else {
		close(release)
	}
	if err := <-done; err != nil {
		t.Errorf("first call: %v", err)
	}
}

// Older logs can hold the same bytes twice. The first entry counts, as in
// verify.
func TestRebuildOfARepeatedLeaf(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	putTrust(t, ctx, st, fix)
	env := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-twice")), Severity: "low",
	}, fix.root)
	request, used := mustEnvelope(t, env), signConsumption(t, fix, "twice")
	digest := evidence.DigestOf(env.Payload)
	entries := []Entry{
		{Kind: KindApprovalRequest, Leaf: request, Index: 0},
		{Kind: KindApprovalRequest, Leaf: request, Index: 1},
		{Kind: KindConsumption, RequestID: digest, Leaf: used, Index: 2},
		{Kind: KindConsumption, RequestID: digest, Leaf: used, Index: 3},
	}
	for range 2 {
		if _, err := st.Rebuild(ctx, entries); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM log_entries`:                      2,
		`SELECT count(*) FROM consumptions`:                     1,
		`SELECT count(*) FROM consumptions WHERE log_index = 2`: 1,
	} {
		if n := countQuery(t, ctx, st, q); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
	}
	// A leaf that the database has at another index is another log.
	if _, err := st.Rebuild(ctx, []Entry{{Kind: KindConsumption, RequestID: digest, Leaf: used, Index: 9}}); err == nil {
		t.Error("the same leaf at another index was accepted")
	}
}

// The database of an older server can hold the second index of an entry that
// is in the log twice. rebuild says so, names the way out and writes nothing.
func TestRebuildOfADatabaseWithTheSecondIndex(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{KindApprovalRequest, KindConsumption} {
		t.Run(kind, func(t *testing.T) {
			_, _, st := openReady(t, ctx)
			defer st.Close()
			fix := newTrustFixture(t)
			putTrust(t, ctx, st, fix)
			env := signRequest(t, fix.keys[0], approval.Request{
				Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-second")), Severity: "low",
			}, fix.root)
			request, used := mustEnvelope(t, env), signConsumption(t, fix, "second")
			digest := evidence.DigestOf(env.Payload)
			log := []Entry{
				{Kind: KindApprovalRequest, Leaf: request, Index: 0},
				{Kind: KindApprovalRequest, Leaf: request, Index: 1},
				{Kind: KindConsumption, RequestID: digest, Leaf: used, Index: 2},
				{Kind: KindConsumption, RequestID: digest, Leaf: used, Index: 3},
			}
			old, first, second := []Entry{log[1]}, "0", "1"
			if kind == KindConsumption {
				old, first, second = []Entry{log[0], log[3]}, "2", "3"
			}
			if _, err := st.Rebuild(ctx, old); err != nil {
				t.Fatal(err)
			}
			before := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries`)
			_, err := st.Rebuild(ctx, log)
			if !errors.Is(err, ErrRebuildIndex) {
				t.Fatalf("%v, want %v", err, ErrRebuildIndex)
			}
			for _, s := range []string{kind, "at index " + first + " in the log", "index " + second + " in the database", "empty database"} {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("the error does not say %q: %v", s, err)
				}
			}
			if n := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries`); n != before {
				t.Errorf("%d log entries, %d before", n, before)
			}
		})
	}
}

// Another entry at the same index is another log.
func TestRebuildOfAnotherLog(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	putTrust(t, ctx, st, fix)
	request := func(finding string) []byte {
		return mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
			Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte(finding)), Severity: "low",
		}, fix.root))
	}
	first := []Entry{{Kind: KindApprovalRequest, Leaf: request("one"), Index: 0}}
	if _, err := st.Rebuild(ctx, first); err != nil {
		t.Fatal(err)
	}
	_, err := st.Rebuild(ctx, []Entry{{Kind: KindApprovalRequest, Leaf: request("two"), Index: 0}})
	if !errors.Is(err, ErrRebuildIndex) || !strings.Contains(err.Error(), "another entry than the log at index 0") {
		t.Errorf("%v, want %v", err, ErrRebuildIndex)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`); n != 1 {
		t.Errorf("%d requests, want the first only", n)
	}
	if _, err := st.Rebuild(ctx, first); err != nil {
		t.Errorf("the same log again: %v", err)
	}
}
