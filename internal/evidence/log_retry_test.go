package evidence

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// holdCheckpoints stops l from publishing checkpoints: entries are still
// integrated, as in a log that publishes them late. l must have an entry.
func holdCheckpoints(t *testing.T, l *Log) (release func()) {
	t.Helper()
	release = func() {
		if err := os.Chmod(l.dir, 0o755); err != nil { // #nosec G302 -- the mode the log directory had.
			t.Error(err)
		}
	}
	if err := os.Chmod(l.dir, 0o555); err != nil { // #nosec G302 -- read-only under t.TempDir.
		t.Fatal(err)
	}
	t.Cleanup(release)
	return release
}

func timedOutAppend(t *testing.T, l *Log, entry []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := l.Append(ctx, entry); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("append without a checkpoint: %v", err)
	}
}

func treeSize(t *testing.T, l *Log) uint64 {
	t.Helper()
	size, err := l.reader.IntegratedSize(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return size
}

// The bytes of an append that ran out of time keep their one index when they
// are appended again before a checkpoint covers them.
func TestAppendAgainAfterTimeoutKeepsTheIndex(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t)
	e.closeLog(t)
	var err error
	if e.log, err = OpenLog(ctx, e.logDir, e.signer, WithDedup()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.log.Append(ctx, []byte("first")); err != nil {
		t.Fatal(err)
	}
	release := holdCheckpoints(t, e.log)
	timedOutAppend(t, e.log, []byte("late"))
	release()
	idx, err := e.log.Append(ctx, []byte("late"))
	if err != nil || idx != 1 {
		t.Errorf("append again: index %d, %v, want 1", idx, err)
	}
	if idx, err = e.log.Append(ctx, []byte("other")); err != nil || idx != 2 {
		t.Errorf("other entry: index %d, %v, want 2", idx, err)
	}
	if n := treeSize(t, e.log); n != 3 {
		t.Errorf("%d entries, want 3", n)
	}
}

// An entry that no checkpoint covers yet is not absent, also not after a
// restart, which is when pending rows are compared with the log.
func TestContainsWaitsForTheCheckpoint(t *testing.T) {
	ctx := context.Background()
	e := newTestEnv(t)
	if _, err := e.log.Append(ctx, []byte("first")); err != nil {
		t.Fatal(err)
	}
	release := holdCheckpoints(t, e.log)
	timedOutAppend(t, e.log, []byte("late"))

	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, ok, err := e.log.Contains(short, []byte("late")); ok || !errors.Is(err, ErrLogRead) {
		t.Errorf("no checkpoint covers the entry: found %v, %v, want ErrLogRead", ok, err)
	}

	// The process ends before the checkpoint.
	stop, cancelStop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelStop()
	if err := e.log.Close(stop); err == nil {
		t.Error("the log closed without the checkpoint")
	}
	time.Sleep(2 * checkpointInterval) // the publisher of the old log is gone
	release()
	e.log = nil
	e.open(t)
	wait, cancelWait := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWait()
	if idx, ok, err := e.log.Contains(wait, []byte("late")); err != nil || !ok || idx != 1 {
		t.Errorf("after a restart: index %d, found %v, %v, want 1", idx, ok, err)
	}
	if _, ok, err := e.log.Contains(wait, []byte("never")); err != nil || ok {
		t.Errorf("an entry that was never appended: found %v, %v", ok, err)
	}
}
