package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

func putActionRequest(t *testing.T, ctx context.Context, st *Store, patch []byte) (string, *appendLog) {
	t.Helper()
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqRaw := mustEnvelope(t, signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low",
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: "repo",
		},
	}, fix.root))
	log := &appendLog{}
	id, err := st.PutRequest(ctx, "p1", reqRaw, log.call)
	if err != nil {
		t.Fatal(err)
	}
	return id, log
}

func TestConsumePatchRejectsChangedDigest(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	reqID, _ := putActionRequest(t, ctx, st, patch)
	called := false
	err := st.ConsumePatch(ctx, reqID, []byte("patch-v2"), []byte("leaf-changed"), func(context.Context) (uint64, error) {
		called = true
		return 2, nil
	})
	if called || !errors.Is(err, approval.ErrParameters) {
		t.Fatalf("changed digest called %v err %v", called, err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); got != 0 {
		t.Fatalf("consumptions after mismatch %d", got)
	}
	if err := st.ApplyPatchAllowed(ctx, reqID, patch); !errors.Is(err, approval.ErrNotConsumed) {
		t.Fatalf("apply after mismatch: %v", err)
	}
}

func TestConsumePatchSecondUseRejected(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	reqID, log := putActionRequest(t, ctx, st, patch)
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-once"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyPatchAllowed(ctx, reqID, patch); err != nil {
		t.Fatal(err)
	}
	err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-twice"), log.call)
	if log.calls != 2 || !errors.Is(err, ErrConsumed) {
		t.Fatalf("second consume calls %d err %v", log.calls, err)
	}
	if err := st.ApplyPatchAllowed(ctx, reqID, []byte("patch-v2")); !errors.Is(err, approval.ErrParameters) {
		t.Fatalf("apply changed patch after consume: %v", err)
	}
}

func TestConsumePatchRejectsUnknownAndRiskAcceptance(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqRaw := mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-patch")), Severity: "low",
	}, fix.root))
	riskID, err := st.PutRequest(ctx, "p1", reqRaw, (&appendLog{}).call)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	appendFn := func(context.Context) (uint64, error) {
		called = true
		return 1, nil
	}
	if err := st.ConsumePatch(ctx, "missing", []byte("p"), []byte("leaf"), appendFn); err == nil || called {
		t.Fatalf("unknown request called %v err %v", called, err)
	}
	if err := st.ConsumePatch(ctx, riskID, []byte("p"), []byte("leaf"), appendFn); err == nil || called {
		t.Fatalf("risk-acceptance called %v err %v", called, err)
	}
	if err := st.ConsumePatch(ctx, "", []byte("p"), []byte("leaf"), appendFn); err == nil {
		t.Fatal("empty request id")
	}
	if err := st.ConsumePatch(ctx, riskID, []byte("p"), nil, appendFn); err == nil {
		t.Fatal("empty leaf")
	}
	if err := st.ConsumePatch(ctx, riskID, []byte("p"), []byte("leaf"), nil); err == nil {
		t.Fatal("nil append")
	}
	if err := st.ApplyPatchAllowed(ctx, riskID, []byte("p")); err == nil {
		t.Fatal("risk-acceptance apply allowed")
	}
}

func TestApplyApprovedPatchRequiresConsumedApprovalID(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	when := applyWhen()
	if err := st.ApplyApprovedPatch(ctx, "missing", patch, "repo", when); err == nil {
		t.Fatal("unknown approval allowed")
	}
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low", Issued: "2026-01-01", Expires: "2026-03-01",
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: "repo",
		},
	}, fix.root)
	log := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[0], reqEnv, fix.root, fix.keys[0].identity())), log.call)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); !errors.Is(err, approval.ErrNotConsumed) {
		t.Fatalf("before consume: %v", err)
	}
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-apply"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, []byte("patch-v2"), "repo", when); !errors.Is(err, approval.ErrParameters) {
		t.Fatalf("changed patch: %v", err)
	}
}

func TestApplyApprovedPatchRejectsOtherTypeAndTarget(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	log := &appendLog{}

	rotateEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low", Issued: "2026-01-01", Expires: "2026-03-01",
		Action: &approval.Action{
			Type: "rotate-tls", ParametersDigest: approval.BindPatch(patch), Target: "repo",
		},
	}, fix.root)
	rotateID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, rotateEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	rotateApproval, err := st.PutApproval(ctx, rotateID, mustEnvelope(t, signApproval(t, fix.keys[0], rotateEnv, fix.root, fix.keys[0].identity())), log.call)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ConsumePatch(ctx, rotateID, patch, []byte("leaf-rotate"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, rotateApproval, patch, "repo", applyWhen()); err == nil {
		t.Fatal("rotate-tls approval applied a patch")
	}

	otherEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low", Issued: "2026-01-01", Expires: "2026-03-01",
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: "other-repo",
		},
	}, fix.root)
	otherID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, otherEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	otherApproval, err := st.PutApproval(ctx, otherID, mustEnvelope(t, signApproval(t, fix.keys[0], otherEnv, fix.root, fix.keys[0].identity())), log.call)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ConsumePatch(ctx, otherID, patch, []byte("leaf-other"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, otherApproval, patch, "repo", applyWhen()); err == nil {
		t.Fatal("approval for another target applied the patch")
	}
	if err := st.ApplyApprovedPatch(ctx, otherApproval, patch, "", applyWhen()); err == nil {
		t.Fatal("empty target allowed")
	}
}

func applyWhen() time.Time {
	return time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
}

func TestApplyPatchAllowedRejectsBeforeConsume(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	reqID, _ := putActionRequest(t, ctx, st, patch)
	if err := st.ApplyPatchAllowed(ctx, reqID, patch); !errors.Is(err, approval.ErrNotConsumed) {
		t.Fatalf("before consume: %v", err)
	}
	if err := st.ApplyPatchAllowed(ctx, "missing", patch); err == nil {
		t.Fatal("unknown request allowed")
	}
	if err := st.ApplyPatchAllowed(ctx, "", patch); err == nil {
		t.Fatal("empty request id allowed")
	}
}
