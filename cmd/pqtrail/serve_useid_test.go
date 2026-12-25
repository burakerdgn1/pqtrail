package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
)

func consumptionIn(t *testing.T, envelope []byte) approval.Consumption {
	t.Helper()
	env, err := evidence.ParseEnvelope(bytes.Clone(envelope))
	if err != nil {
		t.Fatal(err)
	}
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var c approval.Consumption
	if err := st.DecodePredicate(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignConsumptionGivesEveryUseItsOwnID(t *testing.T) {
	slog, _, root := serveLogWithWitness(t)
	params := evidence.DigestOf([]byte("x"))
	var ids []string
	for range 2 {
		raw, err := slog.SignConsumption(root, params, root)
		if err != nil {
			t.Fatal(err)
		}
		c := consumptionIn(t, raw)
		if c.Version != "pqtrail-consumption/v0.2" || len(c.UseID) != 32 || c.RequestDigest != root || c.ParametersDigest != params || c.TrustDigest != root {
			t.Errorf("%+v", c)
		}
		ids = append(ids, c.UseID)
	}
	if ids[0] == ids[1] {
		t.Errorf("two uses with the id %s", ids[0])
	}
}

// approved is an approval that is ready to be consumed.
type approved struct {
	id, requestID, requestDigest, params string
}

func (s *retryServer) approve(t *testing.T, target string) approved {
	t.Helper()
	params := evidence.DigestOf([]byte("params-v1"))
	issued, expires := approvalWindow()
	req := signedRequest(t, s.bela, s.issuer, s.root, params, target, issued, expires)
	status, body := s.post(t, "bela", "/v1/approval-requests", []byte(`{"projectID":"proj","kind":"action","reason":"r","envelope":`+jsonString(t, req)+`}`))
	if status != http.StatusAccepted {
		t.Fatalf("request: %d %s", status, body)
	}
	a := approved{requestID: acceptedID(t, body), params: params}
	status, body = s.post(t, "ada", "/v1/approval-requests/"+a.requestID+"/approvals", approvalJSON(t, signedApproval(t, s.ada, s.issuer, s.root, req)))
	if status != http.StatusAccepted {
		t.Fatalf("approval: %d %s", status, body)
	}
	a.id = acceptedID(t, body)
	env, err := evidence.ParseEnvelope(req)
	if err != nil {
		t.Fatal(err)
	}
	a.requestDigest = evidence.DigestOf(env.Payload)
	return a
}

func (s *retryServer) consume(t *testing.T, a approved) (int, string) {
	t.Helper()
	return s.post(t, "ada", "/v1/approvals/"+a.id+"/consume", approvalConsumeJSON(t, a.params))
}

// uses are the log's consumptions of a's request once the log is at rest.
func (s *retryServer) uses(t *testing.T, a approved) [][]byte {
	t.Helper()
	s.logged(t, store.KindConsumption)
	entries, err := logEntries(t.Context(), s.slog.lg.Dir())
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, e := range entries {
		if e.Kind == store.KindConsumption && e.RequestID == a.requestDigest {
			out = append(out, e.Leaf)
		}
	}
	return out
}

func (s *retryServer) wantOneUse(t *testing.T, a approved, first []byte) {
	t.Helper()
	if status, body := s.consume(t, a); status != http.StatusAccepted {
		t.Errorf("retry: %d %s", status, body)
	}
	if status, body := s.consume(t, a); status != http.StatusConflict || approvalProblem(body) != "approval already consumed" {
		t.Errorf("second use: %d %s", status, body)
	}
	if uses := s.uses(t, a); len(uses) != 1 || !bytes.Equal(uses[0], first) {
		t.Errorf("%d consumptions in the log, want only the first", len(uses))
	}
	if leaf, _, ok, err := s.st.ConsumptionLeaf(t.Context(), a.requestID); err != nil || !ok || !bytes.Equal(leaf, first) {
		t.Errorf("stored: %t, %v, want the first", ok, err)
	}
}

// The API signs each request with a new use id. A retry must still finish the
// use that the failed request began, with that one's id.
func TestRetriedConsumeKeepsTheFirstUseID(t *testing.T) {
	s := newRetryServer(t)

	t.Run("append timed out", func(t *testing.T) {
		a := s.approve(t, "timed-out")
		release := s.hold(t)
		if status, body := s.consume(t, a); status != http.StatusInternalServerError {
			t.Fatalf("append without a checkpoint: %d %s", status, body)
		}
		release()
		s.slog.appendWait = appendWait
		var first []byte
		if err := s.conn.QueryRow(t.Context(), `SELECT leaf FROM consumption_pending WHERE request_id = $1`, a.requestID).Scan(&first); err != nil {
			t.Fatal(err)
		}
		if consumptionIn(t, first).UseID == "" {
			t.Error("the first use has no id")
		}
		s.wantOneUse(t, a, first)
	})

	lost := errors.New("the append failed")
	sign := map[string]func(t *testing.T, a approved) []byte{
		"never logged": func(t *testing.T, a approved) []byte {
			raw, err := s.slog.SignConsumption(a.requestDigest, a.params, s.root)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		},
		"never logged, older server": func(t *testing.T, a approved) []byte {
			st, err := approval.NewConsumption(approval.Consumption{RequestDigest: a.requestDigest, ParametersDigest: a.params, TrustDigest: s.root})
			if err != nil {
				t.Fatal(err)
			}
			env, err := evidence.Sign(s.slog.signer, st)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := env.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			return raw
		},
	}
	for name, first := range sign {
		t.Run(name, func(t *testing.T) {
			a := s.approve(t, name)
			leaf := first(t, a)
			if err := s.st.Consume(t.Context(), a.requestID, leaf, func(context.Context) (uint64, error) { return 0, lost }); !errors.Is(err, lost) {
				t.Fatal(err)
			}
			s.wantOneUse(t, a, leaf)
		})
	}
}

func TestParallelConsumesLeaveOneUse(t *testing.T) {
	s := newRetryServer(t)
	a := s.approve(t, "parallel")
	token, body := s.tokenFor("ada"), approvalConsumeJSON(t, a.params)
	const n = 6
	status, answer, errs := make([]int, n), make([]string, n), make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			status[i], answer[i], errs[i] = postJSON(s.api+"/v1/approvals/"+a.id+"/consume", token, "parallel-"+itoa(i), body)
		})
	}
	wg.Wait()
	ok := 0
	for i := range n {
		switch {
		case errs[i] != nil:
			t.Error(errs[i])
		case status[i] == http.StatusAccepted:
			ok++
		case status[i] != http.StatusConflict:
			t.Errorf("%d %s", status[i], answer[i])
		}
	}
	if uses := s.uses(t, a); ok != 1 || len(uses) != 1 {
		t.Errorf("%d requests accepted, %d consumptions in the log, want one of each", ok, len(uses))
	}
}
