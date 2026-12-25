package store

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

// signUse signs one use as the server does: a new use id unless c has a
// version already. edit changes the statement's other fields.
func signUse(t *testing.T, fix trustFixture, edit func(*approval.Consumption)) []byte {
	t.Helper()
	c := approval.Consumption{
		RequestDigest:    evidence.DigestOf([]byte("request")),
		ParametersDigest: evidence.DigestOf([]byte("v1")),
		TrustDigest:      fix.root,
	}
	if edit != nil {
		edit(&c)
	}
	if c.Version == "" {
		var err error
		if c.UseID, err = approval.NewUseID(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := approval.NewConsumption(c)
	if err != nil {
		t.Fatal(err)
	}
	return signStatement(t, fix, st)
}

func signStatement(t *testing.T, fix trustFixture, st *evidence.Statement) []byte {
	t.Helper()
	env, err := approval.SignStatement(fix.keys[0].signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return mustEnvelope(t, env)
}

func oldFormat(c *approval.Consumption) { c.Version = approval.VersionConsumption }

// A request sent again is signed with a new use id. It finishes the pending use
// and keeps that one's id.
func TestConsumeRetryWithANewUseID(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	st.UseLog(logWith(nil, 0))
	fix := newTrustFixture(t)
	for id, edit := range map[string]func(*approval.Consumption){"use-id": nil, "older-server": oldFormat} {
		t.Run(id, func(t *testing.T) {
			first := signUse(t, fix, edit)
			if err := st.Consume(ctx, id, first, (&appendLog{fail: errAppend}).call); !errors.Is(err, errAppend) {
				t.Fatal(err)
			}
			log := &appendLog{ok: len(id)}
			wantPending(t, st.Consume(ctx, id, signUse(t, fix, nil), log.call), first)
			for name, other := range map[string]func(*approval.Consumption){
				"request":    func(c *approval.Consumption) { c.RequestDigest = evidence.DigestOf([]byte("other")) },
				"parameters": func(c *approval.Consumption) { c.ParametersDigest = evidence.DigestOf([]byte("other")) },
				"trust":      func(c *approval.Consumption) { c.TrustDigest = evidence.DigestOf([]byte("other")) },
			} {
				if err := st.Consume(ctx, id, signUse(t, fix, other), log.call); !errors.Is(err, ErrConsumed) {
					t.Errorf("other %s: %v, want ErrConsumed", name, err)
				}
			}
			if log.calls != 0 {
				t.Errorf("%d appends before the pending envelope was sent", log.calls)
			}
			if err := st.Consume(ctx, id, first, log.call); err != nil || log.calls != 1 {
				t.Errorf("finish: %d appends, %v", log.calls, err)
			}
			if leaf, _, ok, err := st.ConsumptionLeaf(ctx, id); err != nil || !ok || string(leaf) != string(first) {
				t.Errorf("stored: %t, %v, want the first envelope", ok, err)
			}
			for _, leaf := range [][]byte{first, signUse(t, fix, nil), signUse(t, fix, oldFormat)} {
				if err := st.Consume(ctx, id, leaf, log.call); !errors.Is(err, ErrConsumed) || log.calls != 1 {
					t.Errorf("after the commit: %d appends, %v, want ErrConsumed", log.calls, err)
				}
			}
		})
	}
}

func TestConsumeMalformedPendingIsNotTheSameUse(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	st.UseLog(logWith(nil, 0))
	fix := newTrustFixture(t)
	predicate := func(version string, more map[string]string) []byte {
		t.Helper()
		p := map[string]string{
			"version": version, "requestDigest": evidence.DigestOf([]byte("request")),
			"parametersDigest": evidence.DigestOf([]byte("v1")), "trustDigest": fix.root,
		}
		for k, v := range more {
			p[k] = v
		}
		s, err := evidence.NewStatement(approval.PredicateConsumption, []evidence.Subject{{
			Name: "consumption", Digest: map[string]string{"sha256": evidence.DigestOf([]byte("x"))[len("sha256:"):]},
		}}, p)
		if err != nil {
			t.Fatal(err)
		}
		// Bind the subject to the predicate, so that only the predicate is wrong.
		s.Subject[0].Digest["sha256"] = evidence.DigestOf(s.Predicate)[len("sha256:"):]
		return signStatement(t, fix, s)
	}
	for id, pending := range map[string][]byte{
		"not-an-envelope": []byte("leaf"),
		"old-with-use":    predicate(approval.VersionConsumption, map[string]string{"useID": "00112233445566778899aabbccddeeff"}),
		"new-without-use": predicate(approval.VersionConsumptionV02, nil),
		"bad-use":         predicate(approval.VersionConsumptionV02, map[string]string{"useID": "x"}),
		"unknown-member":  predicate(approval.VersionConsumption, map[string]string{"extra": "x"}),
	} {
		t.Run(id, func(t *testing.T) {
			if err := st.Consume(ctx, id, pending, (&appendLog{fail: errAppend}).call); !errors.Is(err, errAppend) {
				t.Fatal(err)
			}
			log := &appendLog{}
			if err := st.Consume(ctx, id, signUse(t, fix, nil), log.call); !errors.Is(err, ErrConsumed) || log.calls != 0 {
				t.Errorf("%d appends, %v, want ErrConsumed", log.calls, err)
			}
		})
	}
}

// Requests that arrive together each have their own use id. One is appended,
// also when the first append fails and another request finishes it.
func TestConsumeUsesAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	st.UseLog(logWith(nil, 0))
	fix := newTrustFixture(t)
	for id, failures := range map[string]int{"first-commits": 0, "first-fails": 1} {
		t.Run(id, func(t *testing.T) {
			const n = 8
			var mu sync.Mutex
			var tried [][]byte
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range errs {
				leaf := signUse(t, fix, nil)
				consume := func(leaf []byte) error {
					return st.Consume(ctx, id, leaf, func(context.Context) (uint64, error) {
						time.Sleep(20 * time.Millisecond)
						mu.Lock()
						defer mu.Unlock()
						tried = append(tried, leaf)
						if len(tried) <= failures {
							return 0, errAppend
						}
						return uint64(90 + failures), nil
					})
				}
				wg.Go(func() {
					err := consume(leaf)
					var pending *PendingEnvelope
					if errors.As(err, &pending) {
						err = consume(pending.Envelope)
					}
					errs[i] = err
				})
			}
			wg.Wait()
			ok, failed := 0, 0
			for _, err := range errs {
				switch {
				case err == nil:
					ok++
				case errors.Is(err, errAppend):
					failed++
				case !errors.Is(err, ErrConsumed):
					t.Error(err)
				}
			}
			if ok != 1 || failed != failures || len(tried) != 1+failures {
				t.Fatalf("%d succeeded, %d failed, %d appends", ok, failed, len(tried))
			}
			for _, leaf := range tried {
				if string(leaf) != string(tried[0]) {
					t.Error("two uses were appended")
				}
			}
		})
	}
}

// The log can hold two uses of one request, for example after the database was
// restored from a backup. The first one counts, whatever its format.
func TestRebuildOfTwoUses(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	putTrust(t, ctx, st, fix)
	env := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-two-uses")), Severity: "low",
	}, fix.root)
	digest := evidence.DigestOf(env.Payload)
	first := signUse(t, fix, oldFormat)
	entries := []Entry{
		{Kind: KindApprovalRequest, Leaf: mustEnvelope(t, env), Index: 0},
		{Kind: KindConsumption, RequestID: digest, Leaf: first, Index: 1},
		{Kind: KindConsumption, RequestID: digest, Leaf: signUse(t, fix, nil), Index: 2},
	}
	for range 2 {
		if _, err := st.Rebuild(ctx, entries); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM log_entries`:                      3,
		`SELECT count(*) FROM consumptions`:                     1,
		`SELECT count(*) FROM consumptions WHERE log_index = 1`: 1,
	} {
		if n := countQuery(t, ctx, st, q); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
	}
}
