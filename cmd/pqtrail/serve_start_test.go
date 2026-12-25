package main

import (
	"bytes"
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
)

// stopWhenListening ends a server as soon as it says that it listens.
type stopWhenListening struct {
	mu   sync.Mutex
	out  bytes.Buffer
	stop context.CancelFunc
}

func (w *stopWhenListening) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if bytes.Contains(p, []byte("listening ")) {
		w.stop()
	}
	return w.out.Write(p)
}

// An entry whose cosignature is missing, because the server stopped in between,
// is shown to the witness before the server takes requests.
func TestServerShowsTheLogToTheWitnessAtStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	app := appDatabase(t, ctx)
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	logDir, logKeys := t.TempDir(), filepath.Join(t.TempDir(), "log-keys")
	if err := evidence.GenerateKeys(logKeys); err != nil {
		t.Fatal(err)
	}
	vkeyPath, url, _ := startConsumeWitness(t, logKeys)
	payload, signed := buildConsumeTrust(t, "https://idp.example", logKeys, vkeyPath, newApprover(t, "ada"), newApprover(t, "bela"), newApprover(t, "cyd"))
	if _, err := st.PutTrust(ctx, trust.Digest(payload), signed); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(logKeys)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg.Append(ctx, []byte("an entry the witness has not seen")); err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(ctx); err != nil {
		t.Fatal(err)
	}

	out := &stopWhenListening{stop: cancel}
	err = cmdServerServe(ctx, []string{"--listen", "127.0.0.1:0", "--issuer", "https://idp.example", "--audience", "pqtrail",
		"--database-url", app, "--log", logDir, "--log-keys", logKeys, "--witness-url", url, "--witness", vkeyPath,
		"--ed25519", filepath.Join(logKeys, evidence.Ed25519PubFile), "--mldsa65", filepath.Join(logKeys, evidence.MLDSA65PubFile),
		"--checkpoint", filepath.Join(logKeys, evidence.CheckpointVKey)}, out)
	if err != nil || !bytes.Contains(out.out.Bytes(), []byte("listening ")) {
		t.Fatalf("serve: %v\n%s", err, out.out.String())
	}
	if kept := keptCheckpoints(t, logDir, logKeys, vkeyPath); len(kept) != 1 || kept[0].Size != 1 {
		t.Errorf("kept %d checkpoints, want one of size 1\n%s", len(kept), out.out.String())
	}
}
