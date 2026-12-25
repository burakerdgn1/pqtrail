package main

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
)

// slowCosigner holds the first request back after the log checkpoint was read.
type slowCosigner struct {
	next    evidence.Cosigner
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
	mu      sync.Mutex
	limits  []time.Time // the deadline of every request, zero if none
}

func (c *slowCosigner) Cosign(ctx context.Context, cp []byte, size uint64, proof evidence.ProofFunc) ([]byte, error) {
	limit, _ := ctx.Deadline()
	c.mu.Lock()
	c.limits = append(c.limits, limit)
	c.mu.Unlock()
	c.once.Do(func() {
		close(c.asked)
		<-c.release
	})
	return c.next.Cosign(ctx, cp, size, proof)
}

// A witness refuses a checkpoint older than the newest it has seen. A request
// that has read the checkpoint must not be overtaken by one for a longer log,
// or a consumption fails because another one was logged at the same time.
func TestWitnessRequestsKeepLogOrder(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, appDatabase(t, ctx))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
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
	slog, err := openServeLog(ctx, logDir, logKeys, url, keys, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slog.Close(context.Background()) })
	payload, signed := buildConsumeTrust(t, "https://idp.example", logKeys, vkeyPath, newApprover(t, "ada"), newApprover(t, "bela"), newApprover(t, "cyd"))
	root := trust.Digest(payload)
	if _, err := st.PutTrust(ctx, root, signed); err != nil {
		t.Fatal(err)
	}
	add := func(params string) {
		raw, err := slog.SignConsumption(root, evidence.DigestOf([]byte(params)), root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := slog.AppendSigned(ctx, raw); err != nil {
			t.Fatal(err)
		}
	}
	slow := &slowCosigner{next: slog.witnesses[0].cosigner, asked: make(chan struct{}), release: make(chan struct{})}
	slog.witnesses[0].cosigner = slow

	add("one")
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := slog.WitnessTime(ctx)
		first <- err
	}()
	<-slow.asked
	add("two")
	go func() { second <- slog.KeepWitnessed(ctx) }()
	time.Sleep(300 * time.Millisecond) // time to overtake, if it could

	// A caller that gives up does not wait for the slow witness.
	gone, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := slog.WitnessTime(gone); err == nil {
		t.Error("a request that ran out of time was answered")
	}
	close(slow.release)
	if err := <-first; err != nil {
		t.Errorf("first request: %v", err)
	}
	if err := <-second; err != nil {
		t.Errorf("second request: %v", err)
	}

	// A server that starts dates what is in the log already.
	add("three")
	var warned strings.Builder
	if err := slog.keepAtStart(ctx, &warned); err != nil || warned.Len() != 0 {
		t.Fatalf("start: %v %q", err, warned.String())
	}
	if kept := keptCheckpoints(t, logDir, logKeys, vkeyPath); len(kept) != 2 || kept[1].Size != 3 {
		t.Errorf("kept %d checkpoints, want sizes 2 and 3", len(kept))
	}

	// An answer that does not come within 10 seconds is not waited for, and the
	// time in the queue counts: the API's write timeout is 60 seconds.
	limited := func(what string, ask func()) {
		t.Helper()
		hold := make(chan struct{})
		busy := make(chan struct{})
		go func() { _ = slog.order.do(ctx, func() error { close(busy); <-hold; return nil }) }()
		<-busy
		start, asked := time.Now(), len(slow.limits)
		time.AfterFunc(500*time.Millisecond, func() { close(hold) })
		ask()
		if len(slow.limits) != asked+1 {
			t.Fatalf("%s: %d witness requests, want one", what, len(slow.limits)-asked)
		}
		if limit := slow.limits[asked].Sub(start); limit < 9*time.Second || limit > 10*time.Second+250*time.Millisecond {
			t.Errorf("%s: the witness request ends after %s, want 10s with the queue", what, limit)
		}
	}
	limited("consumption time", func() {
		if _, err := slog.WitnessTime(ctx); err != nil {
			t.Error(err)
		}
	})
	limited("logged entry", func() {
		if slog.keepOrWarn(ctx, &warned); warned.Len() != 0 {
			t.Error(warned.String())
		}
	})
}
