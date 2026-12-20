package evidence

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"
)

type testEnv struct {
	keyDir string
	logDir string
	signer *Signer
	ver    *Verifier
	log    *Log
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := GenerateKeys(keyDir); err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	s, err := LoadSigner(keyDir)
	if err != nil {
		t.Fatalf("LoadSigner: %v", err)
	}
	v, err := LoadVerifier(keyDir)
	if err != nil {
		t.Fatalf("LoadVerifier: %v", err)
	}
	env := &testEnv{keyDir: keyDir, logDir: filepath.Join(root, "log"), signer: s, ver: v}
	env.open(t)
	return env
}

func (e *testEnv) open(t *testing.T) {
	t.Helper()
	l, err := OpenLog(context.Background(), e.logDir, e.signer)
	if err != nil {
		t.Fatalf("OpenLog: %v", err)
	}
	e.log = l
	t.Cleanup(func() { e.closeLog(t) })
}

func (e *testEnv) closeLog(t *testing.T) {
	t.Helper()
	if e.log == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := e.log.Close(ctx); err != nil {
		t.Errorf("Close: %v", err)
	}
	e.log = nil
}

// testRun is one scan: three artifacts, three signed statements, three log
// entries and the bundle.
type testRun struct {
	artifacts map[string][]byte
	envs      map[string]*Envelope
	indices   map[string]uint64
	bundle    []byte
}

func randomArtifact(t *testing.T, kind string) []byte {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return []byte(`{"kind":"` + kind + `","nonce":"` + hex.EncodeToString(b) + `"}`)
}

func mustSign(t *testing.T, s *Signer, st *Statement, err error) *Envelope {
	t.Helper()
	if err != nil {
		t.Fatalf("statement: %v", err)
	}
	env, err := Sign(s, st)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return env
}

func (e *testEnv) run(t *testing.T) *testRun {
	t.Helper()
	ctx := context.Background()
	r := &testRun{
		artifacts: map[string][]byte{
			EntryCBOM:       randomArtifact(t, "cbom"),
			EntryEvaluation: randomArtifact(t, "result"),
			EntryReport:     randomArtifact(t, "report"),
		},
		envs:    map[string]*Envelope{},
		indices: map[string]uint64{},
	}
	cbomD := DigestOf(r.artifacts[EntryCBOM])
	resD := DigestOf(r.artifacts[EntryEvaluation])
	repD := DigestOf(r.artifacts[EntryReport])

	st, err := NewCBOMStatement(cbomD, CBOMPredicate{Format: "CycloneDX", SpecVersion: "1.7", Scanner: Tool{Name: "pqtrail-scanner-jsts", Version: "0.1.0"}})
	r.envs[EntryCBOM] = mustSign(t, e.signer, st, err)
	st, err = NewEvaluationStatement(resD, cbomD, EvaluationPredicate{Engine: "opa", EngineVersion: "1.23.2", EvaluationDate: "2026-12-15", Evaluations: []PolicyEvaluation{{Policy: "tr-02102-1", PolicyVersion: "2026-01", PolicyDigest: DigestOf([]byte("policy")), ResultDigest: DigestOf([]byte("r1"))}}})
	r.envs[EntryEvaluation] = mustSign(t, e.signer, st, err)
	st, err = NewReportStatement(repD, resD, ReportPredicate{Generator: Tool{Name: "pqtrail", Version: "0.1.0"}, Format: "markdown"})
	r.envs[EntryReport] = mustSign(t, e.signer, st, err)

	var inputs []BundleInput
	for _, name := range entryOrder {
		idx, err := e.log.AppendEnvelope(ctx, r.envs[name])
		if err != nil {
			t.Fatalf("AppendEnvelope(%s): %v", name, err)
		}
		r.indices[name] = idx
		inputs = append(inputs, BundleInput{Name: name, Envelope: r.envs[name], LogIndex: idx})
	}
	r.bundle, err = BuildBundle(ctx, e.log, inputs, r.artifacts)
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}
	return r
}
