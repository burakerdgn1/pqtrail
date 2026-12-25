package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// consumedRevocable is putRevocable with the consumption committed, so only a
// revocation can stop the apply.
func consumedRevocable(t *testing.T, ctx context.Context, st *Store) revocable {
	t.Helper()
	r := putRevocable(t, ctx, st)
	if err := st.ConsumePatch(ctx, r.requestID, racePatch, []byte("leaf-consumed"), r.log.call); err != nil {
		t.Fatal(err)
	}
	return r
}

// leavePending starts a revocation whose append fails after the pending row
// was committed. The leaf may be in the log, so the row stays.
func leavePending(t *testing.T, ctx context.Context, st *Store, r revocable) {
	t.Helper()
	lost := errors.New("append result lost")
	err := st.PutRevocation(ctx, r.approvalID, r.revocation, func(context.Context) (uint64, error) {
		return 0, lost
	})
	if !errors.Is(err, lost) {
		t.Fatalf("revocation: %v", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending WHERE kind = '`+KindRevocation+`'`); n != 1 {
		t.Fatalf("pending revocations %d", n)
	}
}

func commitRevocation(t *testing.T, ctx context.Context, st *Store, r revocable) {
	t.Helper()
	if err := st.PutRevocation(ctx, r.approvalID, r.revocation, r.log.call); err != nil {
		t.Fatal(err)
	}
}

var revocationStates = []struct {
	name string
	put  func(*testing.T, context.Context, *Store, revocable)
	want error
	text string
}{
	{"pending", leavePending, ErrRevocationPending, "revocation pending"},
	{"committed", commitRevocation, ErrRevoked, "revoked"},
}

func wantRefusal(t *testing.T, what string, err, want error, text string) {
	t.Helper()
	if !errors.Is(err, want) || !strings.Contains(err.Error(), text) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func wantClaims(t *testing.T, ctx context.Context, st *Store, want int) {
	t.Helper()
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM patch_applies`); n != want {
		t.Errorf("patch applies %d, want %d", n, want)
	}
}

func TestApplyRefusedByRevocation(t *testing.T) {
	for _, state := range revocationStates {
		t.Run(state.name, func(t *testing.T) {
			ctx := context.Background()
			_, _, st := openReady(t, ctx)
			r := consumedRevocable(t, ctx, st)
			state.put(t, ctx, st, r)
			err := st.ApplyApprovedPatch(ctx, r.approvalID, racePatch, "repo", applyWhen())
			wantRefusal(t, "gate", err, state.want, state.text)
			token, err := st.ClaimPatchApply(ctx, r.approvalID)
			wantRefusal(t, "claim", err, state.want, state.text)
			if token != "" {
				t.Error("refused claim returned a token")
			}
			wantClaims(t, ctx, st, 0)
		})
	}
}

// The claim came first. The recheck before the write still sees the revocation.
func TestRecheckRefusedByRevocationAfterClaim(t *testing.T) {
	for _, state := range revocationStates {
		t.Run(state.name, func(t *testing.T) {
			ctx := context.Background()
			_, _, st := openReady(t, ctx)
			r := consumedRevocable(t, ctx, st)
			token, err := st.ClaimPatchApply(ctx, r.approvalID)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.RecheckApplyApproved(ctx, r.approvalID, racePatch, "repo", applyWhen(), token); err != nil {
				t.Fatalf("before the revocation: %v", err)
			}
			state.put(t, ctx, st, r)
			err = st.RecheckApplyApproved(ctx, r.approvalID, racePatch, "repo", applyWhen(), token)
			wantRefusal(t, "recheck", err, state.want, state.text)
			wantClaims(t, ctx, st, 1)
		})
	}
}

// A pending revocation that never reached the log is dropped by Reconcile and
// no longer stops the apply. One that did reach it becomes a committed one.
func TestApplyAfterPendingRevocationSettles(t *testing.T) {
	for _, inLog := range []bool{false, true} {
		name := map[bool]string{false: "absent", true: "in log"}[inLog]
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			_, _, st := openReady(t, ctx)
			r := consumedRevocable(t, ctx, st)
			leavePending(t, ctx, st, r)
			if err := st.Reconcile(ctx, func([]byte) (uint64, bool, error) { return 70, inLog, nil }); err != nil {
				t.Fatal(err)
			}
			gate := st.ApplyApprovedPatch(ctx, r.approvalID, racePatch, "repo", applyWhen())
			_, claim := st.ClaimPatchApply(ctx, r.approvalID)
			if inLog {
				wantRefusal(t, "gate", gate, ErrRevoked, "revoked")
				wantRefusal(t, "claim", claim, ErrRevoked, "revoked")
				wantClaims(t, ctx, st, 0)
				return
			}
			if gate != nil || claim != nil {
				t.Errorf("gate %v claim %v", gate, claim)
			}
		})
	}
}

// TestClaimDuringRevocationAppend holds a revocation inside its log append.
// Its pending row is committed, so the claim is refused without waiting for
// the append to finish.
func TestClaimDuringRevocationAppend(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, st := openReady(t, ctx)
	r := consumedRevocable(t, ctx, st)
	entered := make(chan struct{})
	release := make(chan struct{})
	revoked := make(chan error, 1)
	go func() {
		revoked <- st.PutRevocation(ctx, r.approvalID, r.revocation, func(ctx context.Context) (uint64, error) {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
			return 70, nil
		})
	}()
	select {
	case <-entered:
	case err := <-revoked:
		t.Fatalf("revocation ended before its append: %v", err)
	}
	_, err := st.ClaimPatchApply(ctx, r.approvalID)
	wantRefusal(t, "claim", err, ErrRevocationPending, "revocation pending")
	close(release)
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	wantClaims(t, ctx, st, 0)
}

// TestClaimWaitsForRevocationLock covers a revocation that holds the consume
// lock but has no pending row yet. The test session stands in for it: the
// claim must wait, and must read the tables again once it has the lock.
func TestClaimWaitsForRevocationLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, app, st := openReady(t, ctx)
	r := consumedRevocable(t, ctx, st)
	holder := mustConnect(t, ctx, app)
	defer func() { _ = holder.Close(context.Background()) }()
	mustExec(t, ctx, holder, lockSession, r.requestID)

	claimed := make(chan error, 1)
	go func() {
		_, err := st.ClaimPatchApply(ctx, r.approvalID)
		claimed <- err
	}()
	waitForConsumeLock(t, ctx, admin, r.requestID, claimed)
	mustExec(t, ctx, holder, `
INSERT INTO statement_pending (kind, subject_id, leaf) VALUES ($1, $2, $3)`, KindRevocation, r.requestID, r.revocation)
	mustExec(t, ctx, holder, unlockSession, r.requestID)
	wantRefusal(t, "claim", <-claimed, ErrRevocationPending, "revocation pending")
	wantClaims(t, ctx, st, 0)
}

func TestClaimWaitingForLockCanBeCancelled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, app, st := openReady(t, ctx)
	r := consumedRevocable(t, ctx, st)
	holder := mustConnect(t, ctx, app)
	defer func() { _ = holder.Close(context.Background()) }()
	mustExec(t, ctx, holder, lockSession, r.requestID)

	claimCtx, stop := context.WithCancel(ctx)
	defer stop()
	claimed := make(chan error, 1)
	go func() {
		_, err := st.ClaimPatchApply(claimCtx, r.approvalID)
		claimed <- err
	}()
	waitForConsumeLock(t, ctx, admin, r.requestID, claimed)
	stop()
	select {
	case err := <-claimed:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled claim: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("claim ignored its cancelled context")
	}
	mustExec(t, ctx, holder, unlockSession, r.requestID)
	wantClaims(t, ctx, st, 0)
	if _, err := st.ClaimPatchApply(ctx, r.approvalID); err != nil {
		t.Errorf("claim after a cancelled one: %v", err)
	}
}

// TestClaimRevocationRace starts both at once. Whatever the order, a claim
// that was granted cannot be written after the revocation, and a refused claim
// leaves no row.
func TestClaimRevocationRace(t *testing.T) {
	for range 8 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		_, _, st := openReady(t, ctx)
		r := consumedRevocable(t, ctx, st)
		var token string
		var claimErr, revokeErr error
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			token, claimErr = st.ClaimPatchApply(ctx, r.approvalID)
		})
		wg.Go(func() {
			<-start
			revokeErr = st.PutRevocation(ctx, r.approvalID, r.revocation, func(context.Context) (uint64, error) {
				return 70, nil
			})
		})
		close(start)
		wg.Wait()
		if revokeErr != nil {
			t.Errorf("revocation: %v", revokeErr)
		}
		switch {
		case claimErr == nil:
			wantClaims(t, ctx, st, 1)
			err := st.RecheckApplyApproved(ctx, r.approvalID, racePatch, "repo", applyWhen(), token)
			wantRefusal(t, "recheck", err, ErrRevoked, "revoked")
		case errors.Is(claimErr, ErrRevoked), errors.Is(claimErr, ErrRevocationPending):
			wantClaims(t, ctx, st, 0)
		default:
			t.Errorf("claim: %v", claimErr)
		}
		cancel()
	}
}
