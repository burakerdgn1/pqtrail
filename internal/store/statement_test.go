package store

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

func TestStatementAppend(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()

	fp := evidence.DigestOf([]byte("finding-log"))
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	reqRaw := mustEnvelope(t, reqEnv)
	reqLog := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", reqRaw, reqLog.call)
	if err != nil || reqID != envelopeID(reqRaw) || reqLog.calls != 1 {
		t.Fatalf("request %s calls %d err %v", reqID, reqLog.calls, err)
	}
	again, err := st.PutRequest(ctx, "p1", reqRaw, reqLog.call)
	if err != nil || again != reqID || reqLog.calls != 1 {
		t.Fatalf("replay %s calls %d err %v", again, reqLog.calls, err)
	}
	assertStatementLog(t, ctx, conn, 1, KindApprovalRequest, reqRaw)
	if project := projectOf(t, ctx, conn, reqID); project != "p1" {
		t.Fatalf("project %q", project)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}

	apEnv := signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{})
	apRaw := mustEnvelope(t, apEnv)
	apLog := &appendLog{ok: 1}
	apID, err := st.PutApproval(ctx, reqID, apRaw, apLog.call)
	if err != nil || apID != envelopeID(apRaw) || apLog.calls != 1 {
		t.Fatalf("approval %s calls %d err %v", apID, apLog.calls, err)
	}
	if again, err := st.PutApproval(ctx, reqID, apRaw, apLog.call); err != nil || again != apID || apLog.calls != 1 {
		t.Fatalf("approval replay %s calls %d err %v", again, apLog.calls, err)
	}
	assertStatementLog(t, ctx, conn, 2, KindApproval, apRaw)
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}

	t.Run("append failure", func(t *testing.T) {
		failEnv := signRequest(t, fix.keys[0], approval.Request{
			Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-fail")), Severity: "low",
		}, fix.root)
		failRaw := mustEnvelope(t, failEnv)
		st.UseLog(func(context.Context, []byte) (uint64, bool, error) { return 0, false, nil })
		failed := &appendLog{fail: errors.New("append failed")}
		if _, err := st.PutRequest(ctx, "p1", failRaw, failed.call); err == nil || err.Error() != "append failed" || failed.calls != 1 {
			t.Fatalf("calls %d err %v", failed.calls, err)
		}
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests WHERE id = '`+envelopeID(failRaw)+`'`); n != 0 {
			t.Fatalf("row %d", n)
		}
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending WHERE kind = '`+KindApprovalRequest+`'`); n != 1 {
			t.Fatalf("pending %d", n)
		}
		if _, err := st.PutRequest(ctx, "p1", failRaw, failed.call); err == nil || err.Error() != "append failed" || failed.calls != 2 {
			t.Fatalf("retry calls %d err %v", failed.calls, err)
		}
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 1 {
			t.Fatalf("pending after retry %d", n)
		}
		okLog := &appendLog{ok: 2}
		id, err := st.PutRequest(ctx, "p1", failRaw, okLog.call)
		if err != nil || id != envelopeID(failRaw) || okLog.calls != 1 {
			t.Fatalf("later %s calls %d err %v", id, okLog.calls, err)
		}
		assertStatementLog(t, ctx, conn, 3, KindApprovalRequest, failRaw)
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
			t.Fatalf("pending after commit %d", n)
		}
	})

	t.Run("unread log does not append again", func(t *testing.T) {
		failEnv := signRequest(t, fix.keys[0], approval.Request{
			Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-unread")), Severity: "low",
		}, fix.root)
		failRaw := mustEnvelope(t, failEnv)
		st.UseLog(nil)
		failed := &appendLog{fail: errors.New("append failed")}
		if _, err := st.PutRequest(ctx, "p1", failRaw, failed.call); err == nil || failed.calls != 1 {
			t.Fatalf("calls %d err %v", failed.calls, err)
		}
		if _, err := st.PutRequest(ctx, "p1", failRaw, failed.call); !errors.Is(err, ErrStatementPending) || failed.calls != 1 {
			t.Fatalf("retry calls %d err %v", failed.calls, err)
		}
		st.UseLog(func(context.Context, []byte) (uint64, bool, error) {
			return 0, false, errors.New("log unreadable")
		})
		_, err := st.PutRequest(ctx, "p1", failRaw, failed.call)
		if err == nil || failed.calls != 1 || !bytes.Contains([]byte(err.Error()), []byte("log unreadable")) {
			t.Fatalf("unreadable calls %d err %v", failed.calls, err)
		}
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending WHERE subject_id = '`+envelopeID(failRaw)+`'`); n != 1 {
			t.Fatalf("pending %d", n)
		}
	})

	t.Run("crash before commit", func(t *testing.T) {
		crashEnv := signRequest(t, fix.keys[0], approval.Request{
			Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-crash")), Severity: "low",
		}, fix.root)
		crashRaw := mustEnvelope(t, crashEnv)
		id := envelopeID(crashRaw)
		if _, err := conn.Exec(ctx, `
INSERT INTO statement_pending (kind, subject_id, leaf, project_id)
VALUES ($1, $2, $3, 'p1')`, KindApprovalRequest, id, crashRaw); err != nil {
			t.Fatal(err)
		}
		st.UseLog(func(_ context.Context, leaf []byte) (uint64, bool, error) {
			if bytes.Equal(leaf, crashRaw) {
				return 9, true, nil
			}
			return 0, false, nil
		})
		replay := &appendLog{}
		got, err := st.PutRequest(ctx, "p1", crashRaw, replay.call)
		if err != nil || got != id || replay.calls != 0 {
			t.Fatalf("while pending id %s calls %d err %v", got, replay.calls, err)
		}
		if project := projectOf(t, ctx, conn, id); project != "p1" {
			t.Fatalf("restored project %q", project)
		}
		assertStatementLog(t, ctx, conn, 9, KindApprovalRequest, crashRaw)
		if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending WHERE subject_id = '`+id+`'`); n != 0 {
			t.Fatalf("pending %d", n)
		}
		if _, err := st.PutRequest(ctx, "p1", crashRaw, replay.call); err != nil || replay.calls != 0 {
			t.Fatalf("after reconcile calls %d err %v", replay.calls, err)
		}
	})

	t.Run("approval crash", func(t *testing.T) {
		crashAp := mustEnvelope(t, signApproval(t, fix.keys[2], reqEnv, fix.root, approval.Identity{}))
		id := envelopeID(crashAp)
		if _, err := conn.Exec(ctx, `
INSERT INTO statement_pending (kind, subject_id, leaf)
VALUES ($1, $2, $3)`, KindApproval, id, crashAp); err != nil {
			t.Fatal(err)
		}
		st.UseLog(func(_ context.Context, leaf []byte) (uint64, bool, error) {
			if bytes.Equal(leaf, crashAp) {
				return 10, true, nil
			}
			return 0, false, nil
		})
		replay := &appendLog{}
		got, err := st.PutApproval(ctx, reqID, crashAp, replay.call)
		if err != nil || got != id || replay.calls != 0 {
			t.Fatalf("while pending id %s calls %d err %v", got, replay.calls, err)
		}
		assertStatementLog(t, ctx, conn, 10, KindApproval, crashAp)
		if _, err := st.PutApproval(ctx, reqID, crashAp, replay.call); err != nil || replay.calls != 0 {
			t.Fatalf("after reconcile calls %d err %v", replay.calls, err)
		}
	})
}

func TestRevocationAppendOrder(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-rev")), Severity: "low",
	}, fix.root)
	wrote := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	apID, err := st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{})), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	rev := mustEnvelope(t, signRevocation(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
	st.UseLog(func(context.Context, []byte) (uint64, bool, error) { return 0, false, nil })
	failed := &appendLog{fail: errors.New("append failed")}
	if err := st.PutRevocation(ctx, apID, rev, failed.call); err == nil || err.Error() != "append failed" || failed.calls != 1 {
		t.Fatalf("calls %d err %v", failed.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); n != 0 {
		t.Fatalf("revocations %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending WHERE kind = '`+KindRevocation+`'`); n != 1 {
		t.Fatalf("pending %d", n)
	}
	consumed := 0
	if err := st.Consume(ctx, reqID, []byte("while-revocation-pending"), func(context.Context) (uint64, error) {
		consumed++
		return 7, nil
	}); !errors.Is(err, ErrRevocationPending) || consumed != 0 {
		t.Fatalf("consume calls %d err %v", consumed, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); n != 0 {
		t.Fatalf("consumptions %d", n)
	}
	other := mustEnvelope(t, signRevocation(t, fix.keys[0], reqEnv, fix.root, approval.Identity{}))
	if err := st.PutRevocation(ctx, apID, other, failed.call); !errors.Is(err, ErrConflict) || failed.calls != 1 {
		t.Fatalf("other revocation calls %d err %v", failed.calls, err)
	}
	okLog := &appendLog{ok: 4}
	if err := st.PutRevocation(ctx, apID, rev, okLog.call); err != nil || okLog.calls != 1 {
		t.Fatalf("calls %d err %v", okLog.calls, err)
	}
	assertStatementLog(t, ctx, conn, 5, KindRevocation, rev)
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}
	if err := st.PutRevocation(ctx, apID, rev, okLog.call); !errors.Is(err, ErrConflict) || okLog.calls != 1 {
		t.Fatalf("second calls %d err %v", okLog.calls, err)
	}
}

func TestStatementPendingLockedAndGarbage(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `
INSERT INTO statement_pending (kind, subject_id, leaf)
VALUES ($1, 'locked', $2)`, KindApprovalRequest, []byte("not-an-envelope")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, lockStatement, KindApprovalRequest, "locked"); err != nil {
		t.Fatal(err)
	}
	if err := st.Reconcile(ctx, func([]byte) (uint64, bool, error) { return 0, false, nil }); err != nil {
		t.Fatal(err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 1 {
		t.Fatalf("locked pending %d", n)
	}
	if _, err := conn.Exec(ctx, unlockStatement, KindApprovalRequest, "locked"); err != nil {
		t.Fatal(err)
	}
	if err := st.Reconcile(ctx, func([]byte) (uint64, bool, error) { return 0, false, nil }); err == nil {
		t.Fatal("garbage envelope dropped")
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 1 {
		t.Fatalf("garbage pending %d", n)
	}
	if err := st.Reconcile(ctx, func([]byte) (uint64, bool, error) {
		return 0, false, errors.New("log unreadable")
	}); err == nil || !bytes.Contains([]byte(err.Error()), []byte("log unreadable")) {
		t.Fatalf("lookup error %v", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 1 {
		t.Fatalf("pending after lookup error %d", n)
	}
}

func TestStatementRebuild(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-rebuild")), Severity: "low",
	}, fix.root)
	reqRaw := mustEnvelope(t, reqEnv)
	apRaw := mustEnvelope(t, signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 2, Leaf: apRaw, Kind: KindApproval, RequestID: evidence.DigestOf(reqEnv.Payload),
	}}); err == nil {
		t.Fatal("approval restored without its request")
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approvals`); n != 0 {
		t.Fatalf("approvals %d", n)
	}
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 1, Leaf: reqRaw, Kind: KindApprovalRequest, RequestID: envelopeID(reqRaw),
	}}); err != nil {
		t.Fatal(err)
	}
	if project := projectOf(t, ctx, conn, envelopeID(reqRaw)); project != "" {
		t.Fatalf("rebuilt project %q", project)
	}
	assertStatementLog(t, ctx, conn, 1, KindApprovalRequest, reqRaw)
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 2, Leaf: apRaw, Kind: KindApproval, RequestID: evidence.DigestOf(reqEnv.Payload),
	}}); err != nil {
		t.Fatal(err)
	}
	assertStatementLog(t, ctx, conn, 2, KindApproval, apRaw)
	if _, err := st.Rebuild(ctx, []Entry{
		{Index: 1, Leaf: reqRaw, Kind: KindApprovalRequest, RequestID: envelopeID(reqRaw)},
		{Index: 2, Leaf: apRaw, Kind: KindApproval, RequestID: evidence.DigestOf(reqEnv.Payload)},
	}); err != nil {
		t.Fatal(err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`) + countQuery(t, ctx, st, `SELECT count(*) FROM approvals`); n != 2 {
		t.Fatalf("rows %d", n)
	}
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 4, Leaf: []byte("not-an-envelope"), Kind: KindApprovalRequest, RequestID: "x",
	}}); err == nil {
		t.Fatal("garbage request leaf")
	}
}

func assertStatementLog(t *testing.T, ctx context.Context, conn *pgx.Conn, index int64, kind string, envelope []byte) {
	t.Helper()
	var gotKind string
	var leaf []byte
	if err := conn.QueryRow(ctx, `SELECT kind, leaf FROM log_entries WHERE log_index = $1`, index).Scan(&gotKind, &leaf); err != nil {
		t.Fatal(err)
	}
	if gotKind != kind || !bytes.Equal(leaf, logIndexLeaf(envelope)) {
		t.Fatalf("log %s %v", gotKind, bytes.Equal(leaf, logIndexLeaf(envelope)))
	}
}

func projectOf(t *testing.T, ctx context.Context, conn *pgx.Conn, id string) string {
	t.Helper()
	var project *string
	if err := conn.QueryRow(ctx, `SELECT project_id FROM approval_requests WHERE id = $1`, id).Scan(&project); err != nil {
		t.Fatal(err)
	}
	if project == nil {
		return ""
	}
	return *project
}
