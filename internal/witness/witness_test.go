package witness_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type logEnv struct {
	keys, dir string
	signer    *evidence.Signer
	ver       *evidence.Verifier
}

func newLog(t *testing.T) *logEnv {
	t.Helper()
	root := t.TempDir()
	e := &logEnv{keys: filepath.Join(root, "keys"), dir: filepath.Join(root, "log")}
	if err := evidence.GenerateKeys(e.keys); err != nil {
		t.Fatal(err)
	}
	var err error
	if e.signer, err = evidence.LoadSigner(e.keys); err != nil {
		t.Fatal(err)
	}
	e.ver = e.signer.Verifier()
	return e
}

// fork is a second log with the same keys and different content.
func (e *logEnv) fork(t *testing.T) *logEnv {
	c := *e
	c.dir = filepath.Join(t.TempDir(), "log")
	return &c
}

// bundle appends one scan to the log and builds its bundle.
func (e *logEnv) bundle(t *testing.T, cosigners ...evidence.Cosigner) ([]byte, error) {
	t.Helper()
	ctx := context.Background()
	l, err := evidence.OpenLog(ctx, e.dir, e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close(ctx) }()

	nonce := []byte(t.Name() + time.Now().String())
	cbom, res, rep := evidence.DigestOf(append(nonce, 'c')), evidence.DigestOf(append(nonce, 'e')), evidence.DigestOf(append(nonce, 'r'))
	var inputs []evidence.BundleInput
	add := func(name string, st *evidence.Statement, err error) {
		if err != nil {
			t.Fatal(err)
		}
		env, err := evidence.Sign(e.signer, st)
		if err != nil {
			t.Fatal(err)
		}
		idx, err := l.AppendEnvelope(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, evidence.BundleInput{Name: name, Envelope: env, LogIndex: idx})
	}
	st, err := evidence.NewCBOMStatement(cbom, evidence.CBOMPredicate{Format: "CycloneDX", SpecVersion: "1.7", Scanner: evidence.Tool{Name: "s", Version: "1"}})
	add(evidence.EntryCBOM, st, err)
	st, err = evidence.NewEvaluationStatement(res, cbom, evidence.EvaluationPredicate{Engine: "opa", EngineVersion: "1", EvaluationDate: "2026-12-17",
		Evaluations: []evidence.PolicyEvaluation{{Policy: "p", PolicyVersion: "1", PolicyDigest: cbom, ResultDigest: res}}})
	add(evidence.EntryEvaluation, st, err)
	st, err = evidence.NewReportStatement(rep, res, evidence.ReportPredicate{Generator: evidence.Tool{Name: "g", Version: "1"}, Format: "markdown"})
	add(evidence.EntryReport, st, err)
	return evidence.BuildBundle(ctx, l, inputs, nil, cosigners...)
}

type env struct {
	log    *logEnv
	dir    string
	vkey   string
	now    time.Time
	srv    *witness.Server
	http   *httptest.Server
	client *witness.Client
}

func newWitness(t *testing.T, log *logEnv) *env {
	t.Helper()
	w := &env{log: log, dir: t.TempDir(), now: t0}
	if err := witness.GenerateKeys(w.dir, "witness.example/w1"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(w.dir, witness.VKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	w.vkey = strings.TrimSpace(string(b))
	w.start(t, true)
	return w
}

func (w *env) config(t *testing.T, init bool) witness.Config {
	t.Helper()
	k, err := witness.LoadKey(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	return witness.Config{Key: k, Logs: []*evidence.Verifier{w.log.ver}, StatePath: filepath.Join(w.dir, "state.json"),
		Init: init, Now: func() time.Time { return w.now }}
}

func (w *env) start(t *testing.T, init bool) {
	t.Helper()
	var err error
	if w.srv, err = witness.NewServer(w.config(t, init)); err != nil {
		t.Fatal(err)
	}
	w.http = httptest.NewServer(w.srv.Handler())
	t.Cleanup(w.stop)
	if w.client, err = witness.NewClient(w.http.URL, w.vkey); err != nil {
		t.Fatal(err)
	}
}

func (w *env) stop() {
	w.http.Close()
	_ = w.srv.Close()
}

func (w *env) trusted(t *testing.T) *evidence.Verifier {
	t.Helper()
	v, err := w.log.ver.WithWitness(w.vkey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func verify(t *testing.T, e *logEnv, bundle []byte, v *evidence.Verifier) (*evidence.Verified, error) {
	t.Helper()
	return evidence.VerifyBundle(context.Background(), bundle, e.dir, v)
}

func checkpointOf(t *testing.T, bundle []byte) string {
	t.Helper()
	b, err := evidence.ParseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return b.Checkpoint
}

func withCheckpoint(t *testing.T, bundle []byte, edit func(string) string) []byte {
	t.Helper()
	b, err := evidence.ParseBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	b.Checkpoint = edit(b.Checkpoint)
	out, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sigLines splits a signed note into its text (with the blank line) and lines.
func sigLines(cp string) (string, []string) {
	i := strings.LastIndex(cp, "\n\n")
	return cp[:i+2], strings.SplitAfter(strings.TrimSuffix(cp[i+2:], "\n"), "\n")
}

func TestCosignedBundleCarriesWitnessTime(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	// Two builds: the second needs the 409 round and a consistency proof.
	for i := range 2 {
		w.now = t0.Add(time.Duration(i) * time.Hour)
		bundle, err := log.bundle(t, w.client)
		if err != nil {
			t.Fatal(err)
		}
		got, err := verify(t, log, bundle, w.trusted(t))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Time.Equal(w.now) || len(got.Checkpoint.Witnesses) != 1 || got.Legacy {
			t.Fatalf("time %v, witnesses %v", got.Time, got.Checkpoint.Witnesses)
		}
	}
}

func TestBundleCheckpointLines(t *testing.T) {
	log := newLog(t)
	w, other := newWitness(t, log), newWitness(t, log)
	cosigned, err := log.bundle(t, w.client)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := log.bundle(t)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := log.bundle(t, other.client)
	if err != nil {
		t.Fatal(err)
	}
	trusted := w.trusted(t)
	_, lines := sigLines(checkpointOf(t, cosigned))
	if len(lines) != 3 {
		t.Fatalf("want Ed25519, ML-DSA and witness lines, got %d", len(lines))
	}
	drop := func(n int) []byte {
		return withCheckpoint(t, cosigned, func(cp string) string {
			text, l := sigLines(cp)
			l = append(append([]string(nil), l[:n]...), l[n+1:]...)
			return text + strings.TrimSuffix(strings.Join(l, ""), "\n") + "\n"
		})
	}
	add := func(line string) []byte {
		return withCheckpoint(t, cosigned, func(cp string) string { return cp + line })
	}
	junk := "— someone.example " + base64.StdEncoding.EncodeToString(make([]byte, 68)) + "\n"

	for name, c := range map[string]struct {
		bundle []byte
		ver    *evidence.Verifier
		want   error
	}{
		"no witness":                  {plain, trusted, evidence.ErrNoWitness},
		"foreign witness":             {foreign, trusted, evidence.ErrUnknownSignature},
		"witness line, none trusted":  {cosigned, log.ver, evidence.ErrUnknownSignature},
		"extra line":                  {add(junk), trusted, evidence.ErrUnknownSignature},
		"witness line twice":          {add(lines[2] + "\n"), trusted, evidence.ErrUnknownSignature},
		"ML-DSA line removed":         {drop(1), trusted, evidence.ErrCheckpointSignature},
		"Ed25519 line removed":        {drop(0), trusted, evidence.ErrCheckpointSignature},
		"witness line removed":        {drop(2), trusted, evidence.ErrNoWitness},
		"relabelled as legacy bundle": {[]byte(strings.Replace(string(cosigned), "bundle/v0.2", "bundle/v0.1", 1)), trusted.AllowLegacy(), evidence.ErrUnknownSignature},
	} {
		if _, err := verify(t, log, c.bundle, c.ver); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// Both witnesses trusted: either one is enough.
	both, err := trusted.WithWitness(other.vkey)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"first": cosigned, "second": foreign} {
		if _, err := verify(t, log, b, both); err != nil {
			t.Errorf("%s witness: %v", name, err)
		}
	}
}

func TestCosignedBundleSingleByteChanges(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	bundle, err := log.bundle(t, w.client)
	if err != nil {
		t.Fatal(err)
	}
	v := w.trusted(t)
	cp := checkpointOf(t, bundle)
	_, lines := sigLines(cp)
	// Every byte of the witness line, including its name and timestamp.
	witnessLine := []byte(lines[2])
	for i := range witnessLine {
		mut := bytes.Clone(witnessLine)
		mut[i] ^= 1
		b := withCheckpoint(t, bundle, func(cp string) string { return strings.Replace(cp, lines[2], string(mut), 1) })
		if _, err := verify(t, log, b, v); err == nil {
			t.Fatalf("change at byte %d of the witness line accepted", i)
		}
	}
}

func TestWitnessKeyMustNotBeALogKey(t *testing.T) {
	log := newLog(t)
	// The log's checkpoint key re-encoded as a cosignature key: self-asserted time.
	b, err := os.ReadFile(filepath.Join(log.keys, evidence.CheckpointVKey))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(b)), "+", 3)
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 4
	vkey := parts[0] + "+00000000+" + base64.StdEncoding.EncodeToString(raw)
	if _, err := log.ver.WithWitness(vkey); !errors.Is(err, evidence.ErrWitnessNotIndependent) {
		t.Fatalf("got %v", err)
	}
}

func TestWitnessRefusesForkAndRollback(t *testing.T) {
	log := newLog(t)
	fork := log.fork(t)
	w := newWitness(t, log)
	old, err := fork.bundle(t) // 3 entries, never shown to the witness
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // 6 entries
		if _, err := log.bundle(t, w.client); err != nil {
			t.Fatal(err)
		}
	}
	// Smaller tree than cosigned.
	cp := []byte(checkpointOf(t, old))
	if code, _, _ := w.post(t, append([]byte("old 6\n\n"), cp...)); code != http.StatusBadRequest {
		t.Errorf("old size above the checkpoint: %d", code)
	}
	if code, ctype, body := w.post(t, append([]byte("old 3\n\n"), cp...)); code != http.StatusConflict || ctype != "text/x.tlog.size" || body != "6\n" {
		t.Errorf("stale old size: %d %s %q", code, ctype, body)
	}
	if _, err := fork.bundle(t, w.client); !errors.Is(err, witness.ErrRefused) || !strings.Contains(err.Error(), "status 422") {
		// the fork now has 6 entries, as many as cosigned, with another root
		t.Errorf("same size, other root: %v", err)
	}
	if _, err := fork.bundle(t, w.client); !errors.Is(err, witness.ErrRefused) || !strings.Contains(err.Error(), "status 422") {
		t.Errorf("larger inconsistent tree: %v", err)
	}
	// The refusals changed nothing: the honest log continues.
	if _, err := log.bundle(t, w.client); err != nil {
		t.Errorf("honest log after refusals: %v", err)
	}
}

func (w *env) post(t *testing.T, body []byte) (int, string, string) {
	t.Helper()
	r, err := http.Post(w.http.URL+witness.AddCheckpointPath, "text/plain", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, r.Header.Get("Content-Type"), string(b)
}

func TestWitnessRejectsBadRequests(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	b, err := log.bundle(t)
	if err != nil {
		t.Fatal(err)
	}
	cp := checkpointOf(t, b)
	text, lines := sigLines(cp)
	h := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"empty":                {"", 400},
		"no old line":          {"\n\n" + cp, 400},
		"non-canonical size":   {"old 00\n\n" + cp, 400},
		"bad proof line":       {"old 0\nabc\n\n" + cp, 400},
		"proof too long":       {"old 0\n" + strings.Repeat(h+"\n", 64) + "\n" + cp, 400},
		"proof for empty tree": {"old 0\n" + h + "\n\n" + cp, 422},
		"unknown origin":       {"old 0\n\n" + strings.Replace(cp, "pqtrail.local/log", "other.example/log", 1), 404},
		"altered tree size":    {"old 0\n\n" + strings.Replace(cp, "\n3\n", "\n4\n", 1), 403},
		"no ML-DSA signature":  {"old 0\n\n" + text + lines[0], 403},
		"too large":            {"old 0\n\n" + strings.Repeat("a", 200<<10), 400},
	} {
		if code, _, body := w.post(t, []byte(c.body)); code != c.want {
			t.Errorf("%s: %d %q, want %d", name, code, body, c.want)
		}
	}
	// Lines of unknown keys are ignored (C2SP tlog-witness).
	junk := "— someone.example " + base64.StdEncoding.EncodeToString(make([]byte, 68)) + "\n"
	if code, _, body := w.post(t, []byte("old 0\n\n"+cp+junk)); code != 200 || !strings.HasPrefix(body, "— witness.example/w1 ") {
		t.Errorf("unknown line: %d %q", code, body)
	}
}

func TestWitnessTimeNeverGoesBack(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	bundle, err := log.bundle(t, w.client)
	if err != nil {
		t.Fatal(err)
	}
	again := []byte(fmt.Sprintf("old 3\n\n%s", checkpointOf(t, mustUncosigned(t, bundle))))

	w.now = t0.Add(-time.Second)
	if code, _, body := w.post(t, again); code != http.StatusServiceUnavailable {
		t.Errorf("clock set back: %d %q", code, body)
	}
	// The limit survives a restart.
	w.stop()
	w.start(t, false)
	if code, _, _ := w.post(t, again); code != http.StatusServiceUnavailable {
		t.Errorf("clock set back after restart: %d", code)
	}
	// Same checkpoint, later time: signed again.
	w.now = t0.Add(time.Minute)
	if code, _, body := w.post(t, again); code != http.StatusOK {
		t.Errorf("re-cosign: %d %q", code, body)
	}
}

// mustUncosigned removes the witness line from the bundle checkpoint.
func mustUncosigned(t *testing.T, bundle []byte) []byte {
	return withCheckpoint(t, bundle, func(cp string) string {
		_, l := sigLines(cp)
		return strings.Replace(cp, l[2]+"\n", "", 1)
	})
}

func TestWitnessStateFile(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	cfg := w.config(t, false)
	if _, err := witness.NewServer(cfg); !errors.Is(err, witness.ErrState) {
		t.Errorf("second witness on the same state: %v", err)
	}
	w.stop()
	for name, content := range map[string]string{"garbage": "x", "other version": `{"version":"v9","time":0,"logs":{}}`,
		"unknown member": `{"version":"pqtrail-witness-state/v0.1","time":0,"logs":{},"x":1}`} {
		if err := os.WriteFile(cfg.StatePath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := witness.NewServer(cfg); !errors.Is(err, witness.ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.Remove(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if _, err := witness.NewServer(cfg); !errors.Is(err, witness.ErrState) {
		t.Errorf("lost state file without --init: %v", err)
	}
}

func TestWitnessUnreachableFailsTheBuild(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	w.stop()
	if _, err := log.bundle(t, w.client); !errors.Is(err, witness.ErrRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestLoadKeyRejectsWidePermissions(t *testing.T) {
	log := newLog(t)
	w := newWitness(t, log)
	if err := os.Chmod(filepath.Join(w.dir, witness.KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := witness.LoadKey(w.dir); !errors.Is(err, witness.ErrInvalidKey) {
		t.Fatalf("got %v", err)
	}
	if err := witness.GenerateKeys(w.dir, "witness.example/w1"); err == nil {
		t.Fatal("existing keys overwritten")
	}
}
