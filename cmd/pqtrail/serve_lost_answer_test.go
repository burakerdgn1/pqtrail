package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/transparency-dev/tessera/client"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// How cutProxy loses a connection.
const (
	passOn     = ""        // the answer reaches the client
	loseAnswer = "answer"  // the server answers; the client gets no byte of it
	loseEarly  = "request" // both sides are closed as soon as the request is sent
	loseLater  = "later"   // both sides are closed when the test says so
)

// cutProxy stands between the client and the API on its own TCP port. Each
// connection carries one request. Once armed, the next connection is cut: the
// network goes away, not the client, so the server sees a closed connection
// and the client an error.
type cutProxy struct {
	addr, target string

	mu       sync.Mutex
	cut      string
	answered chan int      // status of an answer that was lost
	cutNow   chan struct{} // closed by the test to cut a loseLater connection
}

func newCutProxy(t *testing.T, target string) *cutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &cutProxy{addr: ln.Addr().String(), target: strings.TrimPrefix(target, "http://"), answered: make(chan int, 1), cutNow: make(chan struct{})}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { p.serve(t, conn) })
		}
	})
	return p
}

func (p *cutProxy) arm(cut string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = cut
}

func (p *cutProxy) serve(t *testing.T, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	p.mu.Lock()
	cut := p.cut
	p.cut = passOn
	p.mu.Unlock()

	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = server.Close() }()
	if err := req.Write(server); err != nil {
		t.Error(err)
		return
	}
	switch cut {
	case loseEarly:
		return
	case loseLater:
		<-p.cutNow
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(server), req)
	if err != nil {
		t.Error(err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if cut == loseAnswer {
		_, _ = io.Copy(io.Discard, resp.Body)
		p.answered <- resp.StatusCode
		return
	}
	_ = resp.Write(conn)
}

// post sends one request through the proxy on a new connection.
func (p *cutProxy) post(path, token, key string, body []byte) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, "http://"+p.addr+path, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	c := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), err
}

// logDecisions is the approval input that the server's log holds: every
// request, approval and consumption in it, with the log index of every
// approval and consumption.
func (s *retryServer) logDecisions(t *testing.T) approval.Input {
	t.Helper()
	ctx := t.Context()
	f := client.FileFetcher{Root: s.slog.lg.Dir()}
	cp, err := f.ReadCheckpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	size, err := checkpointSize(cp)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, ok, err := s.st.CurrentTrust(ctx)
	if err != nil || !ok {
		t.Fatalf("trust: %t %v", ok, err)
	}
	trustEnv, err := evidence.ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := trust.Parse(trustEnv.Payload)
	if err != nil {
		t.Fatal(err)
	}
	in := approval.Input{Trust: doc, TrustDigest: s.root, Time: time.Now().UTC(), Log: s.slog.verifier}
	for i := range size {
		leaf, err := readLogEntry(ctx, f, i, size)
		if err != nil {
			t.Fatal(err)
		}
		env, err := evidence.ParseEnvelope(bytes.Clone(leaf))
		if err != nil {
			t.Fatal(err)
		}
		st, err := evidence.ParseStatement(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		switch st.PredicateType {
		case approval.PredicateRequest:
			in.Requests = append(in.Requests, env)
		case approval.PredicateApproval:
			in.Approvals = append(in.Approvals, env)
			in.ApprovalIndexes = append(in.ApprovalIndexes, i)
		case approval.PredicateConsumption:
			in.Consumptions = append(in.Consumptions, env)
			in.ConsumptionIndexes = append(in.ConsumptionIndexes, i)
		}
	}
	return in
}

// The server logs a consumption and the network loses its answer, or the
// connection is lost as soon as the request is sent. The client sends the same
// request again. The log then holds one use with one id, and the decisions in the log
// evaluate as one consumed approval. A client that sends the request with a new
// idempotency key, for example after a restart, is told the approval is used.
func TestConsumeRetriedAfterTheConnectionWasLost(t *testing.T) {
	s := newRetryServer(t)
	p := newCutProxy(t, s.api)
	for _, tc := range []struct {
		name, cut string
		newKey    bool
		want      int
	}{
		{"answer lost, same key", loseAnswer, false, http.StatusAccepted},
		{"answer lost, new key", loseAnswer, true, http.StatusConflict},
		// The server sees the closed connection before it reaches the
		// consumption: the first request ends without a write.
		{"lost before the server starts, same key", loseEarly, false, http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := s.approve(t, tc.name)
			path, token, body := "/v1/approvals/"+a.id+"/consume", s.tokenFor("ada"), approvalConsumeJSON(t, a.params)
			key := "lost-" + strings.ReplaceAll(tc.name, " ", "-")
			p.arm(tc.cut)
			if status, answer, err := p.post(path, token, key, body); err == nil {
				t.Fatalf("the client got the first answer: %d %s", status, answer)
			}
			if tc.cut == loseAnswer {
				select {
				case status := <-p.answered:
					if status != http.StatusAccepted {
						t.Fatalf("the server answered the first request with %d", status)
					}
				case <-time.After(time.Minute):
					t.Fatal("the server did not answer the first request")
				}
			}
			if tc.newKey {
				key += "-again"
			}
			status, answer, err := p.post(path, token, key, body)
			if err != nil || status != tc.want {
				t.Fatalf("retry: %d %s %v, want %d", status, answer, err, tc.want)
			}
			uses := s.uses(t, a)
			if len(uses) != 1 {
				t.Fatalf("%d consumptions in the log, want 1", len(uses))
			}
			if consumptionIn(t, uses[0]).UseID == "" {
				t.Error("the use has no id")
			}
			if leaf, _, ok, err := s.st.ConsumptionLeaf(t.Context(), a.requestID); err != nil || !ok || !bytes.Equal(leaf, uses[0]) {
				t.Errorf("stored: %t %v, want the logged use", ok, err)
			}
			// The log also holds the subtests before this one, each used once.
			in := s.logDecisions(t)
			if len(in.Consumptions) != len(in.Requests) {
				t.Fatalf("log has %d requests and %d consumptions", len(in.Requests), len(in.Consumptions))
			}
			out, err := approval.Evaluate(in)
			if err != nil {
				t.Fatalf("evaluate the log: %v", err)
			}
			found := false
			for _, o := range out {
				found = found || o.RequestDigest == a.requestDigest
				if o.Status != approval.StatusConsumed {
					t.Errorf("request %s is %s, want consumed", o.RequestDigest, o.Status)
				}
			}
			if !found {
				t.Error("the request is not in the outcome")
			}
		})
	}
}

// The check above must fail on a second use: a new claim of the same approval
// gets its own id, and the log's decisions then do not evaluate.
func TestLogDecisionsRejectASecondUse(t *testing.T) {
	s := newRetryServer(t)
	a := s.approve(t, "second use")
	if status, body := s.consume(t, a); status != http.StatusAccepted {
		t.Fatalf("first use: %d %s", status, body)
	}
	second, err := s.slog.SignConsumption(a.requestDigest, a.params, s.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.slog.AppendSigned(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	in := s.logDecisions(t)
	if len(in.Consumptions) != 2 {
		t.Fatalf("%d consumptions in the log, want 2", len(in.Consumptions))
	}
	if _, err := approval.Evaluate(in); !errors.Is(err, approval.ErrTwoConsumptions) {
		t.Fatalf("evaluate: %v, want %v", err, approval.ErrTwoConsumptions)
	}
}

// The connection is cut while the server is at work: the use is reserved in
// the database and the append waits for the log. The retry signs a new use id,
// but it must finish the reserved use. The database shows it: the pending row
// before the retry holds the leaf that is stored and logged after it.
func TestConsumeRetriedAfterTheConnectionWasCutMidWork(t *testing.T) {
	s := newRetryServer(t)
	p := newCutProxy(t, s.api)
	a := s.approve(t, "cut mid-work")
	path, token, body := "/v1/approvals/"+a.id+"/consume", s.tokenFor("ada"), approvalConsumeJSON(t, a.params)
	const key = "cut-mid-work"

	release := s.hold(t)
	s.slog.appendWait = 5 * time.Second
	p.arm(loseLater)
	first := make(chan error, 1)
	go func() {
		_, _, err := p.post(path, token, key, body)
		first <- err
	}()
	var pending []byte
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := s.conn.QueryRow(t.Context(), `SELECT leaf FROM consumption_pending WHERE request_id = $1`, a.requestID).Scan(&pending)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			close(p.cutNow)
			t.Fatalf("the server reserved no use: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(p.cutNow)
	if err := <-first; err == nil {
		t.Fatal("the client got an answer to the first request")
	}
	reserved := consumptionIn(t, pending).UseID
	if reserved == "" {
		t.Fatal("the reserved use has no id")
	}
	if n := s.rows(t, "consumptions"); n != 0 {
		t.Fatalf("%d uses stored before the retry, want the reserved one only", n)
	}

	release()
	s.slog.appendWait = appendWait
	status, answer, err := p.post(path, token, key, body)
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("retry: %d %s %v", status, answer, err)
	}
	leaf, _, ok, err := s.st.ConsumptionLeaf(t.Context(), a.requestID)
	if err != nil || !ok || !bytes.Equal(leaf, pending) {
		t.Fatalf("stored use: %t %v, want the leaf that was pending before the retry", ok, err)
	}
	if n := s.rows(t, "consumption_pending"); n != 0 {
		t.Errorf("%d pending rows after the retry", n)
	}
	uses := s.uses(t, a)
	if len(uses) != 1 || !bytes.Equal(uses[0], pending) {
		t.Fatalf("%d consumptions in the log, want only the reserved one", len(uses))
	}
	if got := consumptionIn(t, uses[0]).UseID; got != reserved {
		t.Errorf("logged use id %s, want the reserved %s", got, reserved)
	}
	in := s.logDecisions(t)
	out, err := approval.Evaluate(in)
	if err != nil {
		t.Fatalf("evaluate the log: %v", err)
	}
	if len(out) != 1 || out[0].Status != approval.StatusConsumed {
		t.Errorf("outcome %+v, want consumed", out)
	}
}
