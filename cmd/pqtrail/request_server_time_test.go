package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// TestRequestServerIssuedFromWitness posts a request to --server and checks
// that the signed predicate's issued day is the witness clock, 2026-03-02.
func TestRequestServerIssuedFromWitness(t *testing.T) {
	e := newEnv(t)
	when := time.Date(2026, 3, 2, 15, 4, 5, 0, time.UTC)
	vkey, witnessURL := startWitness(t, e, when)
	trustFile, root := signTrust(t, e, vkey)
	seedLog(t, e)

	var mu sync.Mutex
	var body []byte
	var path string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		body = b
		path = r.URL.Path
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"req-1"}`))
	}))
	t.Cleanup(api.Close)

	ada := filepath.Join(e.root, "ada")
	fp := "sha256:" + strings.Repeat("ab", 32)
	code, out, errs := e.run("request",
		"--server", api.URL,
		"--token", "test-token",
		"--project", "proj",
		"--keys", ada,
		"--trust", trustFile,
		"--trust-root", root,
		"--log", e.log,
		"--log-keys", e.keys,
		"--witness-url", witnessURL,
		"--witness", vkey,
		"--kind", "risk-acceptance",
		"--severity", "low",
		"--expires", "2026-04-01",
		"--reason", "legacy digest still in a test fixture",
		"--fingerprint", fp,
	)
	if code != 0 {
		t.Fatalf("request: %s", errs)
	}
	if strings.Contains(out, "logged") || strings.Contains(errs, "operator's log key") {
		t.Fatalf("server request appended the envelope: stdout %q stderr %q", out, errs)
	}
	mu.Lock()
	gotBody, gotPath := body, path
	mu.Unlock()
	if gotPath != "/v1/approval-requests" {
		t.Fatalf("posted path %q", gotPath)
	}
	var posted struct {
		ProjectID string `json:"projectID"`
		Envelope  string `json:"envelope"`
	}
	if err := json.Unmarshal(gotBody, &posted); err != nil {
		t.Fatal(err)
	}
	if posted.ProjectID != "proj" || posted.Envelope == "" {
		t.Fatalf("posted project %q envelope length %d", posted.ProjectID, len(posted.Envelope))
	}
	env, err := evidence.ParseEnvelope([]byte(posted.Envelope))
	if err != nil {
		t.Fatal(err)
	}
	doc := trustDocument(t, trustFile)
	req, _, err := approval.OpenRequest(env, doc)
	if err != nil {
		t.Fatal(err)
	}
	if req.Issued != "2026-03-02" {
		t.Fatalf("issued %q", req.Issued)
	}
}

// TestRequestServerIssuedRequiresWitnessURL rejects a --server request that
// does not name the witness that dates the log.
func TestRequestServerIssuedRequiresWitnessURL(t *testing.T) {
	e := newEnv(t)
	code, _, errs := e.run("request",
		"--server", "http://127.0.0.1:9",
		"--token", "test-token",
		"--project", "proj",
		"--keys", e.keys,
		"--trust", filepath.Join(e.root, "trust.json"),
		"--trust-root", "sha256:"+strings.Repeat("ab", 32),
		"--log", e.log,
		"--log-keys", e.keys,
		"--kind", "risk-acceptance",
		"--severity", "low",
		"--expires", "2026-04-01",
		"--reason", "legacy digest still in a test fixture",
		"--fingerprint", "sha256:"+strings.Repeat("cd", 32),
	)
	if code == 0 {
		t.Fatal("exit 0")
	}
	if !strings.Contains(errs, "--witness-url") {
		t.Fatalf("stderr %q", errs)
	}
}

func seedLog(t *testing.T, e *env) {
	t.Helper()
	signer, err := evidence.LoadSigner(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	lg, err := evidence.OpenLog(ctx, e.log, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg.Append(ctx, []byte("seed")); err != nil {
		_ = lg.Close(ctx)
		t.Fatal(err)
	}
	if err := lg.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func trustDocument(t *testing.T, path string) *trust.Document {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
