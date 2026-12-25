package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
)

// retryServer is the API over a real log, witness and database. hold keeps the
// log from publishing checkpoints: an append then runs out of time although its
// entry is integrated and gets into the published log after release.
type retryServer struct {
	st       *store.Store
	slog     *serveLog
	conn     *pgx.Conn
	reopen   func() *serveLog
	api      string
	issuer   string
	tokenFor func(string) string
	root     string
	vkeyPath string
	ada      approverKey
	bela     approverKey
	keys     int
}

func newRetryServer(t *testing.T) *retryServer {
	t.Helper()
	ctx := t.Context()
	app := appDatabase(t, ctx)
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	issuer, tlsClient, tokenFor := approvalIssuer(t)
	logDir, logKeys := t.TempDir(), filepath.Join(t.TempDir(), "log-keys")
	if err := evidence.GenerateKeys(logKeys); err != nil {
		t.Fatal(err)
	}
	vkeyPath, url, _ := startConsumeWitness(t, logKeys)
	keys, err := scanKeys(filepath.Join(logKeys, evidence.Ed25519PubFile), filepath.Join(logKeys, evidence.MLDSA65PubFile),
		filepath.Join(logKeys, evidence.CheckpointVKey), "", []string{vkeyPath})
	if err != nil {
		t.Fatal(err)
	}
	s := &retryServer{
		st: st, issuer: issuer, tokenFor: tokenFor, vkeyPath: vkeyPath,
		ada: newApprover(t, "ada"), bela: newApprover(t, "bela"),
	}
	s.reopen = func() *serveLog {
		slog, err := openServeLog(ctx, logDir, logKeys, url, keys, st)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = slog.Close(context.Background()) })
		// The later look at the log would write its warning after the test has
		// ended. serve_logged_test.go has the test for it.
		slog.recheckWait = time.Hour
		if err := reconcileOpenLog(ctx, st, slog.lg); err != nil {
			t.Fatal(err)
		}
		return slog
	}
	s.slog = s.reopen()
	payload, signed := buildConsumeTrust(t, issuer, logKeys, vkeyPath, s.ada, s.bela, newApprover(t, "cyd"))
	s.root = trust.Digest(payload)
	if _, err := st.PutTrust(ctx, s.root, signed); err != nil {
		t.Fatal(err)
	}
	if s.conn, err = pgx.Connect(ctx, app); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.conn.Close(context.Background()) })
	bindRole(t, ctx, s.conn, issuer, "ada", "approver", "executor")
	bindRole(t, ctx, s.conn, issuer, "bela", "requester")
	s.api = approvalAPI(t, st, issuer, tlsClient, keys, s.slog)
	return s
}

// hold also shortens the time an append has. No request may be running.
func (s *retryServer) hold(t *testing.T) (release func()) {
	t.Helper()
	dir := s.slog.lg.Dir()
	release = func() {
		if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the mode the log directory had.
			t.Error(err)
		}
	}
	t.Cleanup(release)
	s.slog.appendWait = 50 * time.Millisecond
	if err := os.Chmod(dir, 0o555); err != nil { // #nosec G302 -- read-only under t.TempDir.
		t.Fatal(err)
	}
	return release
}

func (s *retryServer) post(t *testing.T, who, path string, body []byte) (int, string) {
	t.Helper()
	s.keys++
	return mustPost(t, s.api+path, s.tokenFor(who), "retry-"+itoa(s.keys), body)
}

// logged is the number of log entries of a kind once the log is at rest.
func (s *retryServer) logged(t *testing.T, kind string) int {
	t.Helper()
	time.Sleep(400 * time.Millisecond)
	entries, err := logEntries(t.Context(), s.slog.lg.Dir())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func (s *retryServer) rows(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := s.conn.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// retryStep is one request to the API. post sends it, and signs it anew each
// time unless the same bytes are wanted.
type retryStep struct {
	name, kind, table string
	post              func(t *testing.T) (int, string)
}

// steps returns one request of each kind. Each has its own approval request.
func (s *retryServer) steps(t *testing.T, target string) []retryStep {
	t.Helper()
	params := evidence.DigestOf([]byte("params-v1"))
	issued, expires := approvalWindow()
	request := func(name string) []byte {
		return signedRequest(t, s.bela, s.issuer, s.root, params, target+"-"+name, issued, expires)
	}
	must := func(status int, body string) string {
		t.Helper()
		if status != http.StatusAccepted {
			t.Fatalf("status %d %s", status, body)
		}
		return acceptedID(t, body)
	}
	postRequest := func(t *testing.T, env []byte) (int, string) {
		return s.post(t, "bela", "/v1/approval-requests", []byte(`{"projectID":"proj","kind":"action","reason":"r","envelope":`+jsonString(t, env)+`}`))
	}
	approve := func(t *testing.T, id string, req []byte) (int, string) {
		return s.post(t, "ada", "/v1/approval-requests/"+id+"/approvals", approvalJSON(t, signedApproval(t, s.ada, s.issuer, s.root, req)))
	}
	same := request("same")
	toApprove := request("approve")
	approveID := must(postRequest(t, toApprove))
	toConsume := request("consume")
	consumeID := must(approve(t, must(postRequest(t, toConsume)), toConsume))
	toRevoke := request("revoke")
	revokeID := must(approve(t, must(postRequest(t, toRevoke)), toRevoke))
	return []retryStep{
		{"request, same bytes", store.KindApprovalRequest, "approval_requests", func(t *testing.T) (int, string) {
			return postRequest(t, same)
		}},
		{"request, signed again", store.KindApprovalRequest, "approval_requests", func(t *testing.T) (int, string) {
			return postRequest(t, request("again"))
		}},
		{"approval, signed again", store.KindApproval, "approvals", func(t *testing.T) (int, string) {
			return approve(t, approveID, toApprove)
		}},
		{"consumption", store.KindConsumption, "consumptions", func(t *testing.T) (int, string) {
			return s.post(t, "ada", "/v1/approvals/"+consumeID+"/consume", approvalConsumeJSON(t, params))
		}},
		{"revocation, signed again", store.KindRevocation, "revocations", func(t *testing.T) (int, string) {
			return s.post(t, "ada", "/v1/approvals/"+revokeID+"/revocations", approvalJSON(t, signedRevocation(t, s.ada, s.issuer, s.root, toRevoke)))
		}},
	}
}

func jsonString(t *testing.T, raw []byte) string {
	t.Helper()
	body := string(approvalJSON(t, raw))
	return body[len(`{"envelope":`) : len(body)-1]
}

// A request whose append ran out of time is sent again. The entry gets into the
// log before the retry or only while it runs; either way it stays the one entry.
func TestRetryAfterTimedOutAppend(t *testing.T) {
	if 2*store.LockWait+lookupWait+appendWait+2*witnessWait >= serverWriteTimeout {
		t.Errorf("a retry can take %s, answer within %s", 2*store.LockWait+lookupWait+appendWait+2*witnessWait, serverWriteTimeout)
	}
	s := newRetryServer(t)
	for _, late := range []bool{false, true} {
		target := "landed"
		if late {
			target = "late"
		}
		s.slog.appendWait = appendWait
		for _, step := range s.steps(t, target) {
			t.Run(target+"/"+step.name, func(t *testing.T) {
				entries, rows := s.logged(t, step.kind), s.rows(t, step.table)
				release := s.hold(t)
				if status, body := step.post(t); status != http.StatusInternalServerError {
					t.Fatalf("append without a checkpoint: %d %s", status, body)
				}
				if late {
					time.AfterFunc(300*time.Millisecond, release)
				} else {
					release()
					s.logged(t, step.kind)
				}
				if status, body := step.post(t); status != http.StatusAccepted {
					t.Errorf("retry: %d %s", status, body)
				}
				if n := s.logged(t, step.kind) - entries; n != 1 {
					t.Errorf("%d new log entries, want 1", n)
				}
				if n := s.rows(t, step.table) - rows; n != 1 {
					t.Errorf("%d new rows in %s, want 1", n, step.table)
				}
				if n := s.rows(t, "statement_pending") + s.rows(t, "consumption_pending"); n != 0 {
					t.Errorf("%d pending rows, want 0", n)
				}
				all, err := logEntries(t.Context(), s.slog.lg.Dir())
				if err != nil {
					t.Fatal(err)
				}
				if got := witnessSeen(t, s.vkeyPath); got != uint64(len(all)) {
					t.Errorf("the witness has seen %d entries, want %d", got, len(all))
				}
				if step.kind != store.KindConsumption {
					return
				}
				s.slog.appendWait = appendWait
				if status, body := step.post(t); status != http.StatusConflict || approvalProblem(body) != "approval already consumed" {
					t.Errorf("second use: %d %s", status, body)
				}
				if n := s.logged(t, step.kind) - entries; n != 1 {
					t.Errorf("%d new log entries after the second use, want 1", n)
				}
			})
		}
	}
}

// The process ends after the entry is integrated and before a checkpoint covers
// it. The next start keeps the entry's pending row and finishes it.
func TestRestartAfterTimedOutAppend(t *testing.T) {
	s := newRetryServer(t)
	steps := s.steps(t, "crash")
	before := map[string]int{}
	for _, step := range steps {
		before[step.table] = s.rows(t, step.table)
	}
	release := s.hold(t)
	for _, step := range steps {
		if status, body := step.post(t); status != http.StatusInternalServerError {
			t.Fatalf("%s: append without a checkpoint: %d %s", step.name, status, body)
		}
	}
	stop, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := s.slog.Close(stop); err == nil {
		t.Error("the log closed without the checkpoint")
	}
	time.Sleep(300 * time.Millisecond) // the publisher of the old log is gone
	release()
	s.slog = s.reopen()
	want := map[string]int{"approval_requests": 2, "approvals": 1, "consumptions": 1, "revocations": 1}
	for table, n := range want {
		if got := s.rows(t, table) - before[table]; got != n {
			t.Errorf("%d new rows in %s, want %d", got, table, n)
		}
	}
	if n := s.rows(t, "statement_pending") + s.rows(t, "consumption_pending"); n != 0 {
		t.Errorf("%d pending rows, want 0", n)
	}
}
