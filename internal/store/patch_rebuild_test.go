package store

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// logCopy is what survives the loss of a database: the approval statements in
// the log and the trust document. patch_applies is not part of it.
type logCopy struct {
	root     string
	trust    []byte
	entries  []Entry
	requests map[string]string // request id to statement digest
}

// copyLog reads the statements of st in log order. A consumption names its
// request by statement digest, as the log predicate does.
func copyLog(t *testing.T, ctx context.Context, st *Store) logCopy {
	t.Helper()
	_, trustEnv, ok, err := st.CurrentTrust(ctx)
	if err != nil || !ok {
		t.Fatalf("trust %t %v", ok, err)
	}
	payload, _, err := parseTrustEnvelope(trustEnv)
	if err != nil {
		t.Fatal(err)
	}
	out := logCopy{root: trust.Digest(payload), trust: trustEnv, requests: map[string]string{}}
	leaves := map[string]Entry{}
	collect := func(conn *pgx.Conn, kind, query string) error {
		rows, err := conn.Query(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var leaf []byte
			if err := rows.Scan(&id, &leaf); err != nil {
				return err
			}
			e := Entry{Leaf: bytes.Clone(leaf), Kind: kind, RequestID: id}
			switch kind {
			case KindApprovalRequest:
				env, err := evidence.ParseEnvelope(e.Leaf)
				if err != nil {
					return err
				}
				out.requests[id] = evidence.DigestOf(env.Payload)
			case KindConsumption, KindRevocation:
				e.RequestID = out.requests[id]
			}
			leaves[string(logIndexLeaf(leaf))] = e
		}
		return rows.Err()
	}
	err = st.withConn(ctx, func(conn *pgx.Conn) error {
		for _, q := range [][2]string{
			{KindApprovalRequest, `SELECT id, envelope FROM approval_requests`},
			{KindApproval, `SELECT request_id, envelope FROM approvals`},
			{KindConsumption, `SELECT request_id, leaf FROM consumptions`},
			{KindRevocation, `SELECT request_id, leaf FROM revocations`},
		} {
			if err := collect(conn, q[0], q[1]); err != nil {
				return err
			}
		}
		rows, err := conn.Query(ctx, `SELECT log_index, leaf FROM log_entries ORDER BY log_index`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var index int64
			var hash []byte
			if err := rows.Scan(&index, &hash); err != nil {
				return err
			}
			e, ok := leaves[string(hash)]
			if !ok {
				return errors.New("log entry without a statement")
			}
			e.Index = uint64(index) //nolint:gosec // log_index is checked non-negative
			out.entries = append(out.entries, e)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// openWithTrust replaces the test database with an empty one that has only
// the trust document. The store the copy came from is gone after this.
func openWithTrust(t *testing.T, ctx context.Context, from logCopy) *Store {
	t.Helper()
	_, _, st := openReady(t, ctx)
	if _, err := st.PutTrust(ctx, from.root, from.trust); err != nil {
		t.Fatal(err)
	}
	return st
}

func mustRebuild(t *testing.T, ctx context.Context, st *Store, entries []Entry) {
	t.Helper()
	if _, err := st.Rebuild(ctx, entries); err != nil {
		t.Fatal(err)
	}
}

// wantApplied requires both entry points to refuse every approval as applied.
func wantApplied(t *testing.T, ctx context.Context, st *Store, patch []byte, approvalIDs ...string) {
	t.Helper()
	for _, id := range approvalIDs {
		if err := st.ApplyApprovedPatch(ctx, id, patch, "repo", applyWhen()); !errors.Is(err, ErrPatchApplied) {
			t.Errorf("gate after rebuild: %v", err)
		}
		if token, err := st.ClaimPatchApply(ctx, id); !errors.Is(err, ErrPatchApplied) || token != "" {
			t.Errorf("claim after rebuild: token %t err %v", token != "", err)
		}
		if err := st.RecheckApplyApproved(ctx, id, patch, "repo", applyWhen(), ""); err == nil {
			t.Error("recheck after rebuild accepted an empty token")
		}
	}
}

func patchApplyRows(t *testing.T, ctx context.Context, st *Store) string {
	t.Helper()
	var got string
	if err := st.withConn(ctx, func(conn *pgx.Conn) error {
		return conn.QueryRow(ctx, `
SELECT COALESCE(string_agg(p::text, ';' ORDER BY approval_id), '') FROM patch_applies p`).Scan(&got)
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRebuildKeepsPatchApplied(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	patch := []byte("patch-v1")
	_, first, second := putCriticalAction(t, ctx, st, patch)
	if err := st.ApplyApprovedPatch(ctx, first, patch, "repo", applyWhen()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimPatchApply(ctx, first); err != nil {
		t.Fatal(err)
	}
	saved := copyLog(t, ctx, st)

	fresh := openWithTrust(t, ctx, saved)
	mustRebuild(t, ctx, fresh, saved.entries)
	// second never claimed anything; it names the same request.
	wantApplied(t, ctx, fresh, patch, first, second)

	before := patchApplyRows(t, ctx, fresh)
	mustRebuild(t, ctx, fresh, saved.entries)
	if after := patchApplyRows(t, ctx, fresh); after != before {
		t.Errorf("second rebuild changed the applies: %s -> %s", before, after)
	}
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM patch_applies`); n != 1 {
		t.Errorf("patch applies %d", n)
	}
}

// A backup taken between consume and apply already holds the consumption, so
// this Rebuild inserts none. The lost apply must still count.
func TestRebuildMarksConsumptionFromBackup(t *testing.T) {
	ctx := context.Background()
	patch := []byte("patch-v1")
	for _, tc := range []struct {
		name    string
		entries func(logCopy) []Entry
	}{
		{"full log", func(c logCopy) []Entry { return c.entries }},
		{"no new entries", func(logCopy) []Entry { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, st := openReady(t, ctx)
			_, first, second := putCriticalAction(t, ctx, st, patch)
			mustRebuild(t, ctx, st, tc.entries(copyLog(t, ctx, st)))
			wantApplied(t, ctx, st, patch, first, second)
		})
	}
}

// The approval is added by a later rebuild than the consumption.
func TestRebuildApprovalAfterConsumptionStaysApplied(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	patch := []byte("patch-v1")
	_, first, second := putCriticalAction(t, ctx, st, patch)
	saved := copyLog(t, ctx, st)
	var approvals, rest []Entry
	for _, e := range saved.entries {
		if e.Kind == KindApproval {
			approvals = append(approvals, e)
		} else {
			rest = append(rest, e)
		}
	}
	fresh := openWithTrust(t, ctx, saved)
	mustRebuild(t, ctx, fresh, rest)
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM approvals`); n != 0 {
		t.Fatalf("approvals %d", n)
	}
	mustRebuild(t, ctx, fresh, approvals)
	wantApplied(t, ctx, fresh, patch, first, second)
}

func TestRebuildLeavesLiveClaim(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	patch := []byte("patch-v1")
	_, first, _ := putCriticalAction(t, ctx, st, patch)
	token, err := st.ClaimPatchApply(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	before := patchApplyRows(t, ctx, st)
	mustRebuild(t, ctx, st, copyLog(t, ctx, st).entries)
	if after := patchApplyRows(t, ctx, st); after != before {
		t.Errorf("claim changed: %s -> %s", before, after)
	}
	if err := st.RecheckApplyApproved(ctx, first, patch, "repo", applyWhen(), token); err != nil {
		t.Errorf("live token after rebuild: %v", err)
	}
}

// Only a consumed apply-patch request is marked. An unconsumed one can still
// be consumed and applied after the rebuild.
func TestRebuildMarksOnlyConsumedPatches(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	patch := []byte("patch-v1")
	log := &appendLog{}
	put := func(req approval.Request) (requestID, approvalID string) {
		t.Helper()
		env := signRequest(t, fix.keys[2], req, fix.root)
		requestID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, env), log.call)
		if err != nil {
			t.Fatal(err)
		}
		approvalID, err = st.PutApproval(ctx, requestID, mustEnvelope(t, signApproval(t, fix.keys[0], env, fix.root, approval.Identity{})), log.call)
		if err != nil {
			t.Fatal(err)
		}
		return requestID, approvalID
	}
	action := func(kind string) approval.Request {
		return approval.Request{Kind: approval.KindAction, Action: &approval.Action{
			Type: kind, ParametersDigest: approval.BindPatch(patch), Target: "repo",
		}}
	}
	other, _ := put(action("open-ticket"))
	risk, _ := put(approval.Request{Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-mark"))})
	for _, id := range []string{other, risk} {
		if err := st.Consume(ctx, id, []byte("leaf-"+id), log.call); err != nil {
			t.Fatal(err)
		}
	}
	openID, openApproval := put(action("apply-patch"))
	saved := copyLog(t, ctx, st)

	fresh := openWithTrust(t, ctx, saved)
	mustRebuild(t, ctx, fresh, saved.entries)
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM consumptions`); n != 2 {
		t.Fatalf("consumptions %d", n)
	}
	if rows := patchApplyRows(t, ctx, fresh); rows != "" {
		t.Errorf("marked %s", rows)
	}
	if err := fresh.ConsumePatch(ctx, openID, patch, []byte("leaf-open"), log.call); err != nil {
		t.Fatal(err)
	}
	if err := fresh.ApplyApprovedPatch(ctx, openApproval, patch, "repo", applyWhen()); err != nil {
		t.Errorf("request consumed after the rebuild: %v", err)
	}
	if _, err := fresh.ClaimPatchApply(ctx, openApproval); err != nil {
		t.Errorf("claim after the rebuild: %v", err)
	}
}

// Two envelopes of one statement both receive the consumption, so both count
// as applied. A claim made under the first envelope is kept as it is.
func TestRebuildMarksEveryEnvelopeOfOneStatement(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	patch := []byte("patch-v1")
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindAction,
		Action: &approval.Action{
			Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: "repo",
		},
	}, fix.root)
	log := &appendLog{}
	firstID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), log.call)
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := st.PutApproval(ctx, firstID, mustEnvelope(t, signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{})), log.call)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ConsumePatch(ctx, firstID, patch, []byte("leaf-shared"), log.call); err != nil {
		t.Fatal(err)
	}
	token, err := st.ClaimPatchApply(ctx, approvalID)
	if err != nil {
		t.Fatal(err)
	}
	second := mustEnvelope(t, signSamePayload(t, fix, reqEnv))
	saved := copyLog(t, ctx, st)
	entries := append(saved.entries, Entry{Index: 50, Leaf: second, Kind: KindApprovalRequest})
	wantBoth := func(st *Store) {
		t.Helper()
		for _, id := range []string{firstID, envelopeID(second)} {
			applied, err := st.patchApplied(ctx, id)
			if err != nil || !applied {
				t.Errorf("request applied %t err %v", applied, err)
			}
		}
	}

	mustRebuild(t, ctx, st, entries)
	wantBoth(st)
	if err := st.RecheckApplyApproved(ctx, approvalID, patch, "repo", applyWhen(), token); err != nil {
		t.Errorf("live token after rebuild: %v", err)
	}

	fresh := openWithTrust(t, ctx, saved)
	mustRebuild(t, ctx, fresh, entries)
	wantBoth(fresh)
	wantApplied(t, ctx, fresh, patch, approvalID)
}

// A rebuild that fails leaves no marker behind.
func TestRebuildRollsBackMarkers(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	putCriticalAction(t, ctx, st, []byte("patch-v1"))
	_, err := st.Rebuild(ctx, []Entry{{Index: 90, Leaf: []byte("leaf"), Kind: KindConsumption, RequestID: "sha256:" + strings.Repeat("0", 64)}})
	if err == nil {
		t.Fatal("consumption of an unknown request restored")
	}
	if rows := patchApplyRows(t, ctx, st); rows != "" {
		t.Errorf("marked %s", rows)
	}
}
