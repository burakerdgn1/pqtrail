package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"pqtrail/internal/approval"
)

func TestApplyApprovedPatchReevaluatesFourEyes(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "critical", Issued: "2026-01-01", Expires: "2026-03-01",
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
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-eval"), log.call); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err == nil {
		t.Fatal("apply skipped approval.Evaluate and accepted an under-quorum consumption")
	}
}

func TestApplyApprovedPatchRequiresEvidenceTime(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-time"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", time.Time{}); err == nil {
		t.Fatal("apply without evidence time succeeded")
	}
}

func TestApplyApprovedPatchRejectsExpiredEvidenceTime(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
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
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-expired"), log.call); err != nil {
		t.Fatal(err)
	}
	expired := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", expired); err == nil {
		t.Fatal("apply accepted an approval after its evidence-time expiry")
	}
}

func TestApplyApprovedPatchDoesNotUseWallClockAsEvidenceTime(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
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
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-window"), log.call); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatalf("in-window evidence time was rejected because the wall clock is later: %v", err)
	}
}

func TestApplyApprovedPatchRejectsRevokedApproval(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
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
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-revoke"), log.call); err != nil {
		t.Fatal(err)
	}
	rev := mustEnvelope(t, signRevocation(t, fix.keys[0], reqEnv, fix.root, fix.keys[0].identity()))
	if err := st.PutRevocation(ctx, approvalID, rev, log.call); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", applyWhen()); err == nil {
		t.Fatal("apply accepted a revoked approval")
	}
}

func TestClaimPatchApplyRequiresConsumedApproval(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if _, err := st.ClaimPatchApply(ctx, approvalID); err == nil {
		t.Fatal("claim reserved an approval that was not consumed")
	}
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-claim-consumed"), log.call); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimPatchApply(ctx, approvalID); err != nil {
		t.Fatalf("consumed approval could not be claimed: %v", err)
	}
}

func TestClaimPatchApplyReservesBeforeWrite(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-claim-first"), log.call); err != nil {
		t.Fatal(err)
	}
	when := applyWhen()
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", when, "unclaimed"); err == nil {
		t.Fatal("recheck allowed a write before the approval was claimed")
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatal(err)
	}
	token, err := st.ClaimPatchApply(ctx, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimPatchApply(ctx, approvalID); err == nil {
		t.Fatal("second claim of the same approval succeeded")
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err == nil {
		t.Fatal("claimed approval passed the pre-write gate again")
	}
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", when, token); err != nil {
		t.Fatalf("holder of the claim could not recheck: %v", err)
	}
}

func TestRecheckApplyApprovedRequiresClaimToken(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-claim-token"), log.call); err != nil {
		t.Fatal(err)
	}
	when := applyWhen()
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatal(err)
	}
	token, err := st.ClaimPatchApply(ctx, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" {
		t.Fatal("claim returned an empty token")
	}
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", when, ""); err == nil {
		t.Fatal("recheck allowed a caller that does not hold the claim token")
	}
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", when, "not-the-claim-token"); err == nil {
		t.Fatal("recheck allowed a caller with the wrong claim token")
	}
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", when, token); err != nil {
		t.Fatalf("holder of the claim token could not recheck: %v", err)
	}
}

func TestClaimPatchApplyStoresTokenHash(t *testing.T) {
	ctx := context.Background()
	admin, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-claim-hash"), log.call); err != nil {
		t.Fatal(err)
	}
	when := applyWhen()
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatal(err)
	}
	token, err := st.ClaimPatchApply(ctx, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(ctx) }()
	var stored string
	if err := conn.QueryRow(ctx, `SELECT claim_token FROM patch_applies WHERE approval_id = $1`, approvalID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == token {
		t.Fatal("claim token stored in plaintext")
	}
	sum := sha256.Sum256([]byte(token))
	if stored != hex.EncodeToString(sum[:]) {
		t.Fatalf("stored claim token is not sha256 of the process token")
	}
}

func TestApplyApprovedPatchRefusesSecondApplyAfterConsume(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	approvalID, log, reqID := putApprovedAction(t, ctx, st, patch, "low")
	if err := st.ConsumePatch(ctx, reqID, patch, []byte("leaf-once-apply"), log.call); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimPatchApply(ctx, approvalID); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, approvalID, patch, "repo", when); err == nil {
		t.Fatal("same consumed approval applied twice after a tree rollback")
	}
}

func putApprovedAction(t *testing.T, ctx context.Context, st *Store, patch []byte, severity string) (approvalID string, log *appendLog, reqID string) {
	t.Helper()
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: severity, Issued: "2026-01-01", Expires: "2026-03-01",
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: "repo",
		},
	}, fix.root)
	log = &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err = st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[0], reqEnv, fix.root, fix.keys[0].identity())), log.call)
	if err != nil {
		t.Fatal(err)
	}
	return approvalID, log, reqID
}
