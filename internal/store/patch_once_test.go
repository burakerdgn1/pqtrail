package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pressly/goose/v3"

	"pqtrail/internal/approval"
)

// putCriticalAction stores one critical apply-patch request with two valid
// approvals and consumes it. Both approval ids name the same request.
func putCriticalAction(t *testing.T, ctx context.Context, st *Store, patch []byte) (requestID, first, second string) {
	t.Helper()
	fix := trustSeverities(t, "critical", "critical", "critical")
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
	requestID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 2)
	for i := range ids {
		ids[i], err = st.PutApproval(ctx, requestID, mustEnvelope(t, signApproval(t, fix.keys[i], reqEnv, fix.root, approval.Identity{})), log.call)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ConsumePatch(ctx, requestID, patch, []byte("leaf-critical"), log.call); err != nil {
		t.Fatal(err)
	}
	return requestID, ids[0], ids[1]
}

func TestPatchAppliesOncePerRequest(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	when := applyWhen()
	_, first, second := putCriticalAction(t, ctx, st, patch)
	for _, id := range []string{first, second} {
		if err := st.ApplyApprovedPatch(ctx, id, patch, "repo", when); err != nil {
			t.Fatalf("before any claim: %v", err)
		}
	}
	token, err := st.ClaimPatchApply(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyApprovedPatch(ctx, second, patch, "repo", when); !errors.Is(err, ErrPatchApplied) {
		t.Errorf("sibling approval passed the gate after the request was applied: %v", err)
	}
	if err := st.RecheckApplyApproved(ctx, second, patch, "repo", when, token); err == nil {
		t.Error("sibling approval passed recheck with the first approval's token")
	}
	if got, err := st.ClaimPatchApply(ctx, second); !errors.Is(err, ErrPatchApplied) || got != "" {
		t.Errorf("sibling approval claimed the same request again: token %t err %v", got != "", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM patch_applies`); n != 1 {
		t.Errorf("patch applies %d", n)
	}
	if err := st.RecheckApplyApproved(ctx, first, patch, "repo", when, token); err != nil {
		t.Errorf("holder of the claim could not recheck: %v", err)
	}
}

func TestParallelSiblingClaimsOneWins(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	defer st.Close()
	_, first, second := putCriticalAction(t, ctx, st, []byte("patch-v1"))
	ids := []string{first, second}
	errs := make([]error, len(ids))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			<-start
			_, errs[i] = st.ClaimPatchApply(ctx, id)
		})
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrPatchApplied):
			t.Errorf("losing claim: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d claims of one request succeeded", won)
	}
}

// TestRecheckBindsClaimToRequest covers a row whose request id is not the
// approval's request. The claim path cannot write one, so it is inserted here.
func TestRecheckBindsClaimToRequest(t *testing.T) {
	ctx := context.Background()
	admin, _, st := openReady(t, ctx)
	defer st.Close()
	patch := []byte("patch-v1")
	_, first, _ := putCriticalAction(t, ctx, st, patch)
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(ctx) }()
	mustExec(t, ctx, conn, `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, 'another-request', now(), $2)`, first, claimTokenHash("token"))
	if err := st.RecheckApplyApproved(ctx, first, patch, "repo", applyWhen(), "token"); err == nil {
		t.Fatal("recheck accepted a claim of another request")
	}
}

func TestPatchAppliesRequestUniqueForApp(t *testing.T) {
	ctx := context.Background()
	admin, app, st := openReady(t, ctx)
	defer st.Close()
	super := mustConnect(t, ctx, admin)
	defer func() { _ = super.Close(ctx) }()
	for priv, want := range map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": false, "DELETE": false, "TRUNCATE": false} {
		if got := privilege(t, ctx, super, "pqtrail_app", "patch_applies", priv); got != want {
			t.Errorf("pqtrail_app %s on patch_applies: %v", priv, got)
		}
	}
	if n := triggers(t, ctx, super, "patch_applies"); n != 1 {
		t.Errorf("append-only triggers %d", n)
	}
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	insertApply(t, ctx, conn, "a1", "r1")
	const insert = `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, $2, now(), 'hash')`
	if _, err := conn.Exec(ctx, insert, "a2", "r1"); !isUnique(err) {
		t.Errorf("second apply of one request: %v", err)
	}
	if _, err := conn.Exec(ctx, insert, "a3", ""); err == nil {
		t.Error("apply without a request id stored")
	}
	if _, err := super.Exec(ctx, `UPDATE patch_applies SET request_id = 'r9'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("history update: %v", err)
	}
}

func TestMigratePatchAppliesBackfillsRequest(t *testing.T) {
	ctx := context.Background()
	admin := freshDB(t, ctx)
	if err := migrateUpTo(ctx, admin, 10); err != nil {
		t.Fatal(err)
	}
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(ctx) }()
	insertBareApproval(t, ctx, conn, "r1", "a1")
	insertBareApproval(t, ctx, conn, "r2", "a2")
	insertApply(t, ctx, conn, "a1", "")
	insertApply(t, ctx, conn, "a2", "r2")
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 11 {
		t.Fatalf("version %d", got)
	}
	for approvalID, want := range map[string]string{"a1": "r1", "a2": "r2"} {
		var got string
		if err := conn.QueryRow(ctx, `SELECT request_id FROM patch_applies WHERE approval_id = $1`, approvalID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s request %q, want %q", approvalID, got, want)
		}
	}
	if _, err := conn.Exec(ctx, `DELETE FROM patch_applies`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("append-only trigger after migration: %v", err)
	}
}

func TestMigratePatchAppliesRefusesOldRows(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		rows [][2]string // approval id, stored request id
		want string
	}{
		{"two applies of one request", [][2]string{{"a1", "r1"}, {"a1b", "r1"}}, "applied more than once"},
		{"two applies found by backfill", [][2]string{{"a1", ""}, {"a1b", "r1"}}, "applied more than once"},
		{"request differs from the approval", [][2]string{{"a1", "r2"}}, "does not match"},
		{"request cannot be found", [][2]string{{"gone", ""}}, "no request id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			admin := freshDB(t, ctx)
			if err := migrateUpTo(ctx, admin, 10); err != nil {
				t.Fatal(err)
			}
			conn := mustConnect(t, ctx, admin)
			defer func() { _ = conn.Close(ctx) }()
			insertBareApproval(t, ctx, conn, "r1", "a1", "a1b")
			insertBareApproval(t, ctx, conn, "r2", "a2")
			for _, row := range tc.rows {
				insertApply(t, ctx, conn, row[0], row[1])
			}
			before := applyRows(t, ctx, conn)
			if err := Migrate(ctx, admin); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("migrate: %v", err)
			}
			if got := gooseMax(t, ctx, admin); got != 10 {
				t.Errorf("version %d", got)
			}
			if after := applyRows(t, ctx, conn); after != before {
				t.Errorf("rows changed: %s -> %s", before, after)
			}
			if _, err := conn.Exec(ctx, `DELETE FROM patch_applies`); err == nil {
				t.Error("append-only trigger is off after a refused migration")
			}
		})
	}
}

func TestMigratePatchAppliesDown(t *testing.T) {
	ctx := context.Background()
	admin := freshDB(t, ctx)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	conn := mustConnect(t, ctx, admin)
	defer func() { _ = conn.Close(ctx) }()
	if got := gooseMax(t, ctx, admin); got != 11 {
		t.Fatalf("version %d", got)
	}
	insertApply(t, ctx, conn, "a1", "r1")

	db, err := sql.Open("pqtrail-pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if got := gooseMax(t, ctx, admin); got != 10 {
		t.Fatalf("version after down %d", got)
	}
	if got := applyRows(t, ctx, conn); got != "a1=r1" {
		t.Fatalf("rows after down %s", got)
	}
	// Version 10 has no request constraint, so the old shape is really back.
	insertApply(t, ctx, conn, "a2", "r1")
	if _, err := conn.Exec(ctx, `DELETE FROM patch_applies`); err == nil {
		t.Fatal("append-only trigger missing after down")
	}
	if !privilege(t, ctx, conn, "pqtrail_app", "patch_applies", "INSERT") || privilege(t, ctx, conn, "pqtrail_app", "patch_applies", "UPDATE") {
		t.Fatal("pqtrail_app privileges after down")
	}
}

func insertApply(t *testing.T, ctx context.Context, conn *pgx.Conn, approvalID, requestID string) {
	t.Helper()
	mustExec(t, ctx, conn, `
INSERT INTO patch_applies (approval_id, request_id, applied_at, claim_token)
VALUES ($1, $2, now(), 'hash')`, approvalID, requestID)
}

func insertBareApproval(t *testing.T, ctx context.Context, conn *pgx.Conn, requestID string, approvalIDs ...string) {
	t.Helper()
	mustExec(t, ctx, conn, `
INSERT INTO approval_requests (id, kind, action_digest) VALUES ($1, 'action', '\x01')`, requestID)
	for _, id := range approvalIDs {
		mustExec(t, ctx, conn, `
INSERT INTO approvals (id, request_id, approver, envelope) VALUES ($1, $2, 'apr', '\x01')`, id, requestID)
	}
}

func applyRows(t *testing.T, ctx context.Context, conn *pgx.Conn) string {
	t.Helper()
	var got string
	if err := conn.QueryRow(ctx, `
SELECT COALESCE(string_agg(approval_id || '=' || request_id, ',' ORDER BY approval_id), '')
FROM patch_applies`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}
