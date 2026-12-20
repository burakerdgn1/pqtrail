//go:build !js

package evidence_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net/http/httptest"

	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

func TestWitnessTimePolicyAcceptsOneEligible(t *testing.T) {
	ctx := context.Background()
	log, ver := openPolicyLog(t)
	early := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	later := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	newest := time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC)
	a := serveWitness(t, ver, "witness.example/a", early)
	b := serveWitness(t, ver, "witness.example/b", later)
	c := serveWitness(t, ver, "witness.example/c", newest)
	trusted, err := ver.WithWitness(a.vkey)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err = trusted.WithWitness(b.vkey)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err = trusted.WithWitness(c.vkey)
	if err != nil {
		t.Fatal(err)
	}

	got, err := evidence.WitnessTimePolicy(ctx, log, trusted, 1, []string{a.vkey, b.vkey},
		evidence.WitnessAttempt{VKey: a.vkey, Cosigner: failCosigner{errors.New("witness down")}},
		evidence.WitnessAttempt{VKey: b.vkey, Cosigner: b.client},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(later) {
		t.Fatalf("time %s, want %s", got, later)
	}

	_, err = evidence.WitnessTimePolicy(ctx, log, trusted, 1, []string{a.vkey, b.vkey},
		evidence.WitnessAttempt{VKey: a.vkey, Cosigner: failCosigner{errors.New("a down")}},
		evidence.WitnessAttempt{VKey: b.vkey, Cosigner: failCosigner{errors.New("b down")}},
	)
	if err == nil || !strings.Contains(err.Error(), "witness policy") || !strings.Contains(err.Error(), "1") || !strings.Contains(err.Error(), "2") {
		t.Fatalf("both failed: %v", err)
	}

	_, err = evidence.WitnessTimePolicy(ctx, log, trusted, 1, []string{a.vkey},
		evidence.WitnessAttempt{VKey: b.vkey, Cosigner: b.client},
		evidence.WitnessAttempt{VKey: c.vkey, Cosigner: c.client},
	)
	if err == nil || !strings.Contains(err.Error(), "witness policy") || !strings.Contains(err.Error(), "1") {
		t.Fatalf("ineligible signatures counted: %v", err)
	}

	_, err = evidence.WitnessTimePolicy(ctx, log, trusted, 0, []string{b.vkey},
		evidence.WitnessAttempt{VKey: b.vkey, Cosigner: b.client},
	)
	if err == nil || !strings.Contains(err.Error(), "witness policy") {
		t.Fatalf("required 0: %v", err)
	}
}

func TestWitnessTimeRequiresEveryCosigner(t *testing.T) {
	ctx := context.Background()
	log, ver := openPolicyLog(t)
	when := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	w := serveWitness(t, ver, "witness.example/only", when)
	trusted, err := ver.WithWitness(w.vkey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.WitnessTime(ctx, log, trusted, failCosigner{errors.New("down")}, w.client); err == nil {
		t.Fatal("WitnessTime accepted a failing cosigner")
	}
	got, err := evidence.WitnessTime(ctx, log, trusted, w.client)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(when) {
		t.Fatalf("time %s, want %s", got, when)
	}
}

type failCosigner struct{ err error }

func (f failCosigner) Cosign(context.Context, []byte, uint64, evidence.ProofFunc) ([]byte, error) {
	return nil, f.err
}

type policyWitness struct {
	vkey   string
	client *witness.Client
}

func openPolicyLog(t *testing.T) (*evidence.Log, *evidence.Verifier) {
	t.Helper()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := evidence.GenerateKeys(keys); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	log, err := evidence.OpenLog(context.Background(), filepath.Join(root, "log"), signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := log.Close(ctx); err != nil {
			t.Errorf("close log: %v", err)
		}
	})
	return log, signer.Verifier()
}

func serveWitness(t *testing.T, log *evidence.Verifier, name string, now time.Time) policyWitness {
	t.Helper()
	dir := t.TempDir()
	if err := witness.GenerateKeys(dir, name); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, witness.VKeyFile)) // #nosec G304 -- temp dir from the test.
	if err != nil {
		t.Fatal(err)
	}
	key, err := witness.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{log},
		StatePath: filepath.Join(dir, "state.json"), Init: true,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		hs.Close()
		_ = srv.Close()
	})
	vkey := strings.TrimSpace(string(raw))
	client, err := witness.NewClient(hs.URL, vkey)
	if err != nil {
		t.Fatal(err)
	}
	return policyWitness{vkey: vkey, client: client}
}
