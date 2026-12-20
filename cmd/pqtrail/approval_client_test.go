package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/evidence"
)

func TestApprovalClientRequestPostsProjectAndEnvelope(t *testing.T) {
	e := newEnv(t)
	vkey, witnessURL := startWitness(t, e, time.Date(2026, 3, 2, 15, 4, 5, 0, time.UTC))
	trustFile, trustRoot := signTrust(t, e, vkey)
	seedLog(t, e)
	token := "super-secret-token"
	const project = "proj-1"
	const wantID = "req-1"
	var gotPath, gotAuth, gotKey string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.Header.Get("Idempotency-Key")
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		gotBody = b
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"` + wantID + `"}`))
	}))
	t.Cleanup(srv.Close)

	fp := "sha256:" + strings.Repeat("ab", 32)
	code, out, errs := e.run("request",
		"--server", srv.URL,
		"--token", token,
		"--project", project,
		"--keys", filepath.Join(e.root, "ada"),
		"--trust", trustFile,
		"--trust-root", trustRoot,
		"--log", e.log,
		"--log-keys", e.keys,
		"--witness-url", witnessURL,
		"--witness", vkey,
		"--kind", "risk-acceptance",
		"--severity", "high",
		"--expires", time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02"),
		"--reason", "legacy algorithm in a named fixture",
		"--fingerprint", fp,
	)
	if code != 0 {
		t.Fatalf("request --server: %s", errs)
	}
	if strings.Contains(errs, "operator's log key") {
		t.Fatalf("local log append: %s", errs)
	}
	if out != wantID+"\n" {
		t.Fatalf("stdout %q", out)
	}
	if strings.Contains(out, token) || strings.Contains(errs, token) || strings.Contains(errs, "operator's log key") {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
	if gotPath != "/v1/approval-requests" || gotAuth != "Bearer "+token || gotKey == "" {
		t.Fatalf("path %q auth %q idempotency %q", gotPath, gotAuth, gotKey)
	}
	var body struct {
		ProjectID string `json:"projectID"`
		Envelope  string `json:"envelope"`
	}
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("body: %v %s", err, gotBody)
	}
	if body.ProjectID != project {
		t.Fatalf("projectID %q", body.ProjectID)
	}
	if _, err := evidence.ParseEnvelope([]byte(body.Envelope)); err != nil {
		t.Fatalf("envelope: %v", err)
	}
}

func TestApprovalClientConsumeRejectsNon202(t *testing.T) {
	token := "super-secret-token"
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var gotPath, gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		gotBody = b
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"type":"about:blank","title":"conflict","status":409,"detail":"already consumed `+token+`"}`)
	}))
	t.Cleanup(srv.Close)

	code, out, errs := runCmd(t, "consume",
		"--server", srv.URL,
		"--token", token,
		"--approval-id", "appr-1",
		"--parameters-digest", digest,
	)
	if code == 0 {
		t.Fatal("non-202 returned success")
	}
	if gotPath != "/v1/approvals/appr-1/consume" || gotAuth != "Bearer "+token {
		t.Fatalf("path %q auth %q", gotPath, gotAuth)
	}
	var body struct {
		ParametersDigest string `json:"parametersDigest"`
	}
	if err := json.Unmarshal(gotBody, &body); err != nil {
		t.Fatalf("body: %v %s", err, gotBody)
	}
	if body.ParametersDigest != digest {
		t.Fatalf("parametersDigest %q", body.ParametersDigest)
	}
	if !strings.Contains(errs, "already consumed") || !strings.Contains(errs, "409") || strings.Contains(errs, token) || strings.Contains(out, token) {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
}

func TestRequestWithoutServerKeepsLocalUsage(t *testing.T) {
	code, _, errs := runCmd(t, "request")
	if code == 0 {
		t.Fatal("request without flags succeeded")
	}
	if !strings.Contains(errs, "need --log, --log-keys, --keys, --trust, --trust-root and --out") {
		t.Fatalf("stderr %q", errs)
	}
}
