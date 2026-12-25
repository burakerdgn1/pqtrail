package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

// After every entry the server logs, the witness has seen the log with that
// entry. It then refuses a copy of the log made before a revocation, so the
// copy cannot pass for the current log.
func TestWitnessLearnsOfEveryLoggedEntry(t *testing.T) {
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
	vkeyPath, url, stopWitness := startConsumeWitness(t, logKeys)
	keys, err := scanKeys(filepath.Join(logKeys, evidence.Ed25519PubFile), filepath.Join(logKeys, evidence.MLDSA65PubFile),
		filepath.Join(logKeys, evidence.CheckpointVKey), "", []string{vkeyPath})
	if err != nil {
		t.Fatal(err)
	}
	slog, err := openServeLog(ctx, logDir, logKeys, url, keys, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slog.Close(context.Background()) })

	ada, bela := newApprover(t, "ada"), newApprover(t, "bela")
	payload, signed := buildConsumeTrust(t, issuer, logKeys, vkeyPath, ada, bela, newApprover(t, "cyd"))
	root := trust.Digest(payload)
	if _, err := st.PutTrust(ctx, root, signed); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	bindRole(t, ctx, conn, issuer, "ada", "approver", "executor")
	bindRole(t, ctx, conn, issuer, "bela", "requester")
	api := approvalAPI(t, st, issuer, tlsClient, keys, slog)

	seen := func(step string, want uint64) {
		t.Helper()
		if got := witnessSeen(t, vkeyPath); got != want {
			t.Errorf("after the %s the witness has seen %d entries, want %d", step, got, want)
		}
	}
	params := evidence.DigestOf([]byte("params-v1"))
	issued, expires := approvalWindow()
	approved := func(target string, size uint64) (approvalID string, revocation []byte) {
		t.Helper()
		req := signedRequest(t, bela, issuer, root, params, target, issued, expires)
		id := postRequest(t, api, tokenFor("bela"), "req-"+target, "proj", req)
		seen("request", size+1)
		status, body := mustPost(t, api+"/v1/approval-requests/"+id+"/approvals", tokenFor("ada"), "appr-"+target,
			approvalJSON(t, signedApproval(t, ada, issuer, root, req)))
		if status != http.StatusAccepted {
			t.Fatalf("approval: %d %s", status, body)
		}
		seen("approval", size+2)
		return acceptedID(t, body), approvalJSON(t, signedRevocation(t, ada, issuer, root, req))
	}

	consumed, _ := approved("edge-1", 0)
	status, body := mustPost(t, api+"/v1/approvals/"+consumed+"/consume", tokenFor("ada"), "consume", approvalConsumeJSON(t, params))
	if status != http.StatusAccepted {
		t.Fatalf("consume: %d %s", status, body)
	}
	seen("consumption", 3)

	revoked, revocation := approved("edge-2", 3)
	before := t.TempDir()
	if err := os.CopyFS(before, os.DirFS(logDir)); err != nil {
		t.Fatal(err)
	}
	status, body = mustPost(t, api+"/v1/approvals/"+revoked+"/revocations", tokenFor("ada"), "revoke", revocation)
	if status != http.StatusAccepted {
		t.Fatalf("revocation: %d %s", status, body)
	}
	seen("revocation", 6)

	// The older copy is a valid log with valid signatures; only the witness
	// knows better.
	cp, err := os.ReadFile(filepath.Join(before, "checkpoint")) // #nosec G304 -- a copy under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	none := func(context.Context, uint64) ([][]byte, error) { return nil, nil }
	if _, err := slog.witnesses[0].cosigner.Cosign(ctx, cp, 5, none); !errors.Is(err, witness.ErrRefused) || !strings.Contains(err.Error(), "it has seen 6 entries, this log has 5") {
		t.Errorf("the witness on a copy from before the revocation: %v", err)
	}

	// The entry is in the log although its commit failed: index 8 is taken.
	failed, revocation := approved("edge-3", 6)
	if _, err := conn.Exec(ctx, `INSERT INTO log_entries (log_index, leaf, kind, state) VALUES (8, 'taken', 'test', 'committed')`); err != nil {
		t.Fatal(err)
	}
	status, body = mustPost(t, api+"/v1/approvals/"+failed+"/revocations", tokenFor("ada"), "revoke-failed", revocation)
	if status != http.StatusInternalServerError {
		t.Fatalf("revocation whose commit fails: %d %s", status, body)
	}
	seen("revocation whose commit failed", 9)

	// Without the witness a revocation still counts, and the operator is told.
	late, revocation := approved("edge-4", 9)
	stopWitness()
	status, body = mustPost(t, api+"/v1/approvals/"+late+"/revocations", tokenFor("ada"), "revoke-down", revocation)
	if status != http.StatusAccepted {
		t.Fatalf("revocation with the witness down: %d %s", status, body)
	}
	seen("revocation with the witness down", 11)
	var cfg httpapi.Config
	var warned strings.Builder
	slog.configure(&cfg, &warned)
	if cfg.Logged(ctx); !strings.Contains(warned.String(), "the log was not cosigned") {
		t.Errorf("warning %q", warned.String())
	}
}

// lockedText collects warnings of several goroutines.
type lockedText struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// serveLogWithWitness opens an empty log as the server does. Its witness and
// the further ones are in the trust document; only the first one answers.
func serveLogWithWitness(t *testing.T, further ...string) (slog *serveLog, vkeyPath, trustRoot string) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(ctx, appDatabase(t, ctx))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	logKeys := filepath.Join(t.TempDir(), "log-keys")
	if err := evidence.GenerateKeys(logKeys); err != nil {
		t.Fatal(err)
	}
	vkeyPath, url, _ := startConsumeWitness(t, logKeys)
	paths, listed := append([]string{vkeyPath}, further...), []byte{}
	for _, p := range paths {
		listed = append(listed, mustRead(t, p)...)
	}
	keys, err := scanKeys(filepath.Join(logKeys, evidence.Ed25519PubFile), filepath.Join(logKeys, evidence.MLDSA65PubFile),
		filepath.Join(logKeys, evidence.CheckpointVKey), "", paths)
	if err != nil {
		t.Fatal(err)
	}
	slog, err = openServeLog(ctx, t.TempDir(), logKeys, url, keys, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slog.Close(context.Background()) })
	all := filepath.Join(t.TempDir(), "vkeys")
	if err := os.WriteFile(all, listed, 0o600); err != nil {
		t.Fatal(err)
	}
	payload, signed := buildConsumeTrust(t, "https://idp.example", logKeys, all, newApprover(t, "ada"), newApprover(t, "bela"), newApprover(t, "cyd"))
	trustRoot = trust.Digest(payload)
	if _, err := st.PutTrust(ctx, trustRoot, signed); err != nil {
		t.Fatal(err)
	}
	return slog, vkeyPath, trustRoot
}

// A witness that has not cosigned still accepts an older copy of the log, so
// the operator is told also when another one has.
func TestServerNamesAWitnessThatDidNotCosign(t *testing.T) {
	other := t.TempDir()
	if err := witness.GenerateKeys(other, "witness.example/w2"); err != nil {
		t.Fatal(err)
	}
	slog, vkeyPath, root := serveLogWithWitness(t, filepath.Join(other, witness.VKeyFile))
	raw, err := slog.SignConsumption(root, evidence.DigestOf([]byte("x")), root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slog.AppendSigned(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	var warned strings.Builder
	slog.keepOrWarn(t.Context(), &warned)
	if got := witnessSeen(t, vkeyPath); got != 1 || !strings.Contains(warned.String(), "not cosigned by every configured witness") {
		t.Errorf("the first witness has seen %d entries, want 1; warning %q", got, warned.String())
	}
}

// An append that runs out of time can still get its entry into the log. The
// operator is told, and the witness learns of the entry without a further one.
func TestWitnessLearnsOfAnEntryWhoseAppendFailed(t *testing.T) {
	ctx := t.Context()
	slog, vkeyPath, root := serveLogWithWitness(t)
	if slog.appendWait+2*witnessWait >= serverWriteTimeout || slog.recheckWait != recheckWait {
		t.Errorf("append %s and two witness requests of %s, answer within %s; recheck after %s", slog.appendWait, witnessWait, serverWriteTimeout, slog.recheckWait)
	}
	slog.appendWait, slog.recheckWait = 2*time.Millisecond, 3*time.Second
	var warned lockedText
	var cfg httpapi.Config
	slog.configure(&cfg, &warned)

	raw, err := slog.SignConsumption(root, evidence.DigestOf([]byte("late")), root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.AppendSigned(ctx, raw); err == nil {
		t.Fatal("an append of 2 ms was answered")
	}
	cfg.LogUnknown(ctx)
	if got := warned.String(); !strings.Contains(got, "may be in the log without the witness knowing it") {
		t.Errorf("warning %q", got)
	}
	deadline := time.Now().Add(20 * time.Second)
	for witnessSeen(t, vkeyPath) != 1 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	entries, err := logEntries(ctx, slog.lg.Dir())
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d entries, %v: the late append did not get into the log", len(entries), err)
	}
	// The checkpoint is kept in the log directory after the witness has answered.
	_, v, _, err := slog.eligibleWitnesses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := evidence.WitnessedCheckpoints(slog.lg.Dir(), v)
	for err == nil && len(kept) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		kept, err = evidence.WitnessedCheckpoints(slog.lg.Dir(), v)
	}
	if err != nil || len(kept) != 1 {
		t.Errorf("%d kept checkpoints, %v, want one", len(kept), err)
	}
	if got := witnessSeen(t, vkeyPath); got != 1 || strings.Contains(warned.String(), "not cosigned") {
		t.Errorf("the witness has seen %d entries, want 1: %s", got, warned.String())
	}
}

// witnessSeen is the log size in the state file of startConsumeWitness: what
// the witness will not go back behind.
func witnessSeen(t *testing.T, vkeyPath string) uint64 {
	t.Helper()
	var state struct {
		Logs map[string]struct {
			Size uint64 `json:"size"`
		} `json:"logs"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(filepath.Dir(vkeyPath), "state.json")), &state); err != nil {
		t.Fatal(err)
	}
	return state.Logs[evidence.DefaultOrigin].Size
}

func signedRevocation(t *testing.T, who approverKey, issuer, trustDigest string, request []byte) []byte {
	t.Helper()
	env, err := evidence.ParseEnvelope(request)
	if err != nil {
		t.Fatal(err)
	}
	st, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: evidence.DigestOf(env.Payload),
		TrustDigest:   trustDigest,
		Approver:      approval.Identity{ID: who.id, Issuer: issuer, Subject: who.subject},
	})
	if err != nil {
		t.Fatal(err)
	}
	return marshalSigned(t, who.signer, st)
}
