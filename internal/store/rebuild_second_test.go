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

// A second signature of the same statement is a different envelope id and the
// same payload digest. PutRequest rejects it before the log. Rebuild of a log
// that already contains both envelopes keeps the consumption on every id.
func TestRebuildSecondSignatureSameDigest(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	fp := evidence.DigestOf([]byte("finding-second-signature"))
	firstEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	first := mustEnvelope(t, firstEnv)
	secondEnv := signSamePayload(t, fix, firstEnv)
	second := mustEnvelope(t, secondEnv)
	if _, _, err := approval.OpenRequest(firstEnv, &fix.doc); err != nil {
		t.Fatal(err)
	}
	if _, _, err := approval.OpenRequest(secondEnv, &fix.doc); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) || !bytes.Equal(firstEnv.Payload, secondEnv.Payload) {
		t.Fatal("second signature did not keep the payload")
	}
	digest := evidence.DigestOf(firstEnv.Payload)
	id1 := envelopeID(first)
	id2 := envelopeID(second)
	if id1 == id2 || digest == id1 || digest == id2 {
		t.Fatalf("ids %s %s digest %s", id1, id2, digest)
	}

	log := &appendLog{}
	got, err := st.PutRequest(ctx, "p1", first, log.call)
	if err != nil || got != id1 {
		t.Fatalf("first id %s err %v", got, err)
	}
	if _, err := st.PutRequest(ctx, "p1", second, log.call); !errors.Is(err, ErrConflict) || log.calls != 1 {
		t.Fatalf("second signature calls %d err %v", log.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`); n != 1 {
		t.Fatalf("requests %d", n)
	}
	again, err := st.PutRequest(ctx, "p1", first, log.call)
	if err != nil || again != id1 || log.calls != 1 {
		t.Fatalf("replay id %s calls %d err %v", again, log.calls, err)
	}

	_, _, fresh := openReady(t, ctx)
	if err := fresh.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, fresh, fix)
	leaf := []byte("consumption-both-signatures")
	if _, err := fresh.Rebuild(ctx, []Entry{
		{Index: 1, Leaf: first, Kind: KindApprovalRequest},
		{Index: 2, Leaf: second, Kind: KindApprovalRequest},
		{Index: 3, Leaf: leaf, Kind: KindConsumption, RequestID: digest},
	}); err != nil {
		t.Fatal(err)
	}
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM approval_requests`); n != 2 {
		t.Fatalf("rebuilt requests %d", n)
	}
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM consumptions`); n != 2 {
		t.Fatalf("consumptions %d", n)
	}
	if n := countQuery(t, ctx, fresh, `SELECT count(*) FROM log_entries WHERE kind = '`+KindConsumption+`'`); n != 1 {
		t.Fatalf("consumption log rows %d", n)
	}
	seen := map[string][]byte{}
	if err := fresh.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `SELECT request_id, leaf FROM consumptions`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var gotLeaf []byte
			if err := rows.Scan(&id, &gotLeaf); err != nil {
				return err
			}
			seen[id] = gotLeaf
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{id1, id2} {
		if !bytes.Equal(seen[id], leaf) {
			t.Fatalf("consumption %s leaf %q", id, seen[id])
		}
		called := &appendLog{}
		err := fresh.Consume(ctx, id, []byte("again-"+id), called.call)
		if called.calls != 0 || !errors.Is(err, ErrConsumed) {
			t.Fatalf("consume %s calls %d err %v", id, called.calls, err)
		}
	}
}

// The log may place the approval between the two signatures, or the second
// signature after the consumption. Rebuild must keep both request ids consumed
// and must not append again.
func TestRebuildSecondSignatureKeepsApprovalAndLateRequest(t *testing.T) {
	ctx := context.Background()
	fix := newTrustFixture(t)
	fp := evidence.DigestOf([]byte("finding-second-signature-approval"))
	firstEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	first := mustEnvelope(t, firstEnv)
	second := mustEnvelope(t, signSamePayload(t, fix, firstEnv))
	appr := mustEnvelope(t, signApproval(t, fix.keys[1], firstEnv, fix.root, approval.Identity{}))
	digest := evidence.DigestOf(firstEnv.Payload)
	id1 := envelopeID(first)
	id2 := envelopeID(second)
	leaf := []byte("consumption-after-approval")

	cases := []struct {
		name    string
		entries []Entry
	}{
		{
			name: "second signature after consumption",
			entries: []Entry{
				{Index: 1, Leaf: first, Kind: KindApprovalRequest},
				{Index: 2, Leaf: appr, Kind: KindApproval},
				{Index: 3, Leaf: leaf, Kind: KindConsumption, RequestID: digest},
				{Index: 4, Leaf: second, Kind: KindApprovalRequest},
			},
		},
		{
			name: "approval after both signatures",
			entries: []Entry{
				{Index: 1, Leaf: first, Kind: KindApprovalRequest},
				{Index: 2, Leaf: second, Kind: KindApprovalRequest},
				{Index: 3, Leaf: appr, Kind: KindApproval},
				{Index: 4, Leaf: leaf, Kind: KindConsumption, RequestID: digest},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, st := openReady(t, ctx)
			if err := st.CreateProject(ctx, "p1", "one"); err != nil {
				t.Fatal(err)
			}
			putTrust(t, ctx, st, fix)
			if _, err := st.Rebuild(ctx, tc.entries); err != nil {
				t.Fatal(err)
			}
			if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`); n != 2 {
				t.Fatalf("requests %d", n)
			}
			if n := countQuery(t, ctx, st, `SELECT count(*) FROM approvals`); n != 1 {
				t.Fatalf("approvals %d", n)
			}
			if n := countQuery(t, ctx, st, `SELECT count(*) FROM consumptions`); n != 2 {
				t.Fatalf("consumptions %d", n)
			}
			for _, id := range []string{id1, id2} {
				called := &appendLog{}
				err := st.Consume(ctx, id, []byte("again-"+id), called.call)
				if called.calls != 0 || !errors.Is(err, ErrConsumed) {
					t.Fatalf("consume %s calls %d err %v", id, called.calls, err)
				}
			}
		})
	}
}

func signSamePayload(t *testing.T, fix trustFixture, env *evidence.Envelope) *evidence.Envelope {
	t.Helper()
	for range 4 {
		signed, err := fix.keys[0].signer.SignDSSE(evidence.PayloadType, env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		prev, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, prev) {
			return signed
		}
	}
	t.Fatal("signatures were identical")
	return nil
}
