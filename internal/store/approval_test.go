package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

type approvalKey struct {
	signer              *trust.Signer
	id, issuer, subject string
}

func (k approvalKey) identity() approval.Identity {
	return approval.Identity{ID: k.id, Issuer: k.issuer, Subject: k.subject}
}

type trustFixture struct {
	doc      trust.Document
	payload  []byte
	envelope []byte
	root     string
	keys     []approvalKey
}

func newApprovalKey(t *testing.T, n int) approvalKey {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	signer, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("a%d", n)
	return approvalKey{
		signer: signer, id: id,
		issuer: "https://idp.example/" + id, subject: "sub-" + id,
	}
}

func newTrustFixture(t *testing.T) trustFixture {
	t.Helper()
	keys := make([]approvalKey, 3)
	approvers := make([]trust.Approver, len(keys))
	for i := range keys {
		keys[i] = newApprovalKey(t, i)
		approvers[i] = keys[i].signer.Approver(keys[i].id, keys[i].issuer, keys[i].subject, "low")
	}
	doc := trust.Document{
		Log:         trust.Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	}
	payload, err := trust.Init(doc)
	if err != nil {
		t.Fatal(err)
	}
	signed := payload
	for _, k := range keys {
		signed, err = trust.Sign(signed, k.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	root := trust.Digest(payload)
	if err := trust.VerifyChain([][]byte{signed}, root); err != nil {
		t.Fatal(err)
	}
	return trustFixture{doc: doc, payload: payload, envelope: signed, root: root, keys: keys}
}

func signRequest(t *testing.T, k approvalKey, r approval.Request, trustDigest string) *evidence.Envelope {
	t.Helper()
	if r.Requester == (approval.Identity{}) {
		r.Requester = k.identity()
	}
	if r.TrustDigest == "" {
		r.TrustDigest = trustDigest
	}
	if r.Issued == "" {
		r.Issued = "2026-01-01"
	}
	if r.Expires == "" {
		r.Expires = "2026-03-01"
	}
	if r.Reason == "" {
		r.Reason = "bounded acceptance"
	}
	if r.Severity == "" {
		r.Severity = "low"
	}
	st, err := approval.NewRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(k.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func signApproval(t *testing.T, k approvalKey, req *evidence.Envelope, trustDigest string, who approval.Identity) *evidence.Envelope {
	t.Helper()
	if who == (approval.Identity{}) {
		who = k.identity()
	}
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   trustDigest,
		Approver:      who,
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(k.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func signRevocation(t *testing.T, k approvalKey, req *evidence.Envelope, trustDigest string, who approval.Identity) *evidence.Envelope {
	t.Helper()
	if who == (approval.Identity{}) {
		who = k.identity()
	}
	st, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   trustDigest,
		Approver:      who,
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(k.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func mustEnvelope(t *testing.T, env *evidence.Envelope) []byte {
	t.Helper()
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// appendLog records each append and returns a distinct log index on success.
type appendLog struct {
	calls int
	ok    int
	fail  error
}

func (a *appendLog) call(context.Context) (uint64, error) {
	a.calls++
	if a.fail != nil {
		return 0, a.fail
	}
	a.ok++
	return uint64(a.ok), nil
}

func putTrust(t *testing.T, ctx context.Context, st *Store, fix trustFixture) {
	t.Helper()
	version, err := st.PutTrust(ctx, fix.root, fix.envelope)
	if err != nil {
		t.Fatal(err)
	}
	if version != 1 {
		t.Fatalf("version %d", version)
	}
}

func TestApprovalRoundTrip(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, "p2", "two"); err != nil {
		t.Fatal(err)
	}
	fp := evidence.DigestOf([]byte("finding-a"))
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	reqRaw := mustEnvelope(t, reqEnv)
	early := &appendLog{}
	if _, err := st.PutRequest(ctx, "p1", reqRaw, early.call); err == nil || early.calls != 0 {
		t.Fatalf("stored a request before trust calls %d err %v", early.calls, err)
	}
	putTrust(t, ctx, st, fix)
	ap := &appendLog{}

	reqID, err := st.PutRequest(ctx, "p1", reqRaw, ap.call)
	if err != nil {
		t.Fatal(err)
	}
	if reqID != envelopeID(reqRaw) {
		t.Fatalf("request id %s", reqID)
	}
	again, err := st.PutRequest(ctx, "p1", reqRaw, ap.call)
	if err != nil || again != reqID {
		t.Fatalf("idempotent request %s %v", again, err)
	}
	if _, err := st.PutRequest(ctx, "p2", reqRaw, ap.call); !errors.Is(err, ErrConflict) {
		t.Fatalf("other project %v", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`); n != 1 {
		t.Fatalf("requests %d", n)
	}

	apEnv := signApproval(t, fix.keys[1], reqEnv, fix.root, approval.Identity{})
	apRaw := mustEnvelope(t, apEnv)
	apID, err := st.PutApproval(ctx, reqID, apRaw, ap.call)
	if err != nil {
		t.Fatal(err)
	}
	if apID != envelopeID(apRaw) {
		t.Fatalf("approval id %s", apID)
	}
	if again, err := st.PutApproval(ctx, reqID, apRaw, ap.call); err != nil || again != apID {
		t.Fatalf("idempotent approval %s %v", again, err)
	}
	gotReq, gotDigest, kind, params, ok, err := st.LoadApproval(ctx, apID)
	if err != nil || !ok {
		t.Fatalf("load %v ok %v", err, ok)
	}
	if gotReq != reqID || gotDigest != evidence.DigestOf(reqEnv.Payload) || kind != approval.KindRiskAcceptance || params != "" {
		t.Fatalf("load %s %s %s %q", gotReq, gotDigest, kind, params)
	}
	if project, ok, err := st.ProjectForApproval(ctx, apID); err != nil || !ok || project != "p1" {
		t.Fatalf("approval project %s %v %v", project, ok, err)
	}
	if project, ok, err := st.ProjectForApprovalRequest(ctx, reqID); err != nil || !ok || project != "p1" {
		t.Fatalf("request project %s %v %v", project, ok, err)
	}
	if _, _, _, _, ok, err := st.LoadApproval(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing approval ok %v err %v", ok, err)
	}

	paramsDigest := evidence.DigestOf([]byte("params-v1"))
	actEnv := signRequest(t, fix.keys[2], approval.Request{
		Kind: approval.KindAction, Severity: "low",
		Action: &approval.Action{
			Type: "rotate-tls", ParametersDigest: paramsDigest, Target: "edge-1",
		},
	}, fix.root)
	actRaw := mustEnvelope(t, actEnv)
	actID, err := st.PutRequest(ctx, "p1", actRaw, ap.call)
	if err != nil {
		t.Fatal(err)
	}
	actAp := mustEnvelope(t, signApproval(t, fix.keys[0], actEnv, fix.root, approval.Identity{}))
	actApID, err := st.PutApproval(ctx, actID, actAp, ap.call)
	if err != nil {
		t.Fatal(err)
	}
	gotReq, gotDigest, kind, params, ok, err = st.LoadApproval(ctx, actApID)
	if err != nil || !ok || gotReq != actID || gotDigest != evidence.DigestOf(actEnv.Payload) || kind != approval.KindAction || params != paramsDigest {
		t.Fatalf("action load %s %s %s %q ok %v err %v", gotReq, gotDigest, kind, params, ok, err)
	}

	unknownEnv := signApprovalDigest(t, fix.keys[0], "sha256:"+strings.Repeat("ab", 32), fix.root)
	if _, err := st.PutApproval(ctx, actID, mustEnvelope(t, unknownEnv), ap.call); err == nil || ap.calls != 4 {
		t.Fatalf("unknown request calls %d err %v", ap.calls, err)
	}

	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	var (
		rowKind, requester string
		fingerprint        *string
		action             []byte
		expires            time.Time
	)
	if err := conn.QueryRow(ctx, `
SELECT kind, fingerprint, action_digest, expires_at, requester
FROM approval_requests WHERE id = $1`, reqID).Scan(&rowKind, &fingerprint, &action, &expires, &requester); err != nil {
		t.Fatal(err)
	}
	if rowKind != approval.KindRiskAcceptance || fingerprint == nil || *fingerprint != fp || action != nil || requester != fix.keys[0].id {
		t.Fatalf("risk row %s %v %d %s", rowKind, fingerprint, len(action), requester)
	}
	if !expires.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expires %s", expires)
	}
	var actionLen int
	var actionFP *string
	if err := conn.QueryRow(ctx, `
SELECT fingerprint, octet_length(action_digest)
FROM approval_requests WHERE id = $1`, actID).Scan(&actionFP, &actionLen); err != nil {
		t.Fatal(err)
	}
	if actionFP != nil || actionLen != 32 {
		t.Fatalf("action subject %v len %d", actionFP, actionLen)
	}
	var requestDigest, approver string
	if err := conn.QueryRow(ctx, `
SELECT request_digest, approver FROM approvals WHERE id = $1`, apID).Scan(&requestDigest, &approver); err != nil {
		t.Fatal(err)
	}
	if requestDigest != evidence.DigestOf(reqEnv.Payload) || approver != fix.keys[1].id {
		t.Fatalf("approval row %s %s", requestDigest, approver)
	}
	if ap.calls != 4 || ap.ok != 4 {
		t.Fatalf("appends calls %d ok %d", ap.calls, ap.ok)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries`); n != 4 {
		t.Fatalf("log entries %d", n)
	}
}

func TestApprovalPredicateIdentity(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	fp := evidence.DigestOf([]byte("finding-a"))
	badReq := mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
		Requester: fix.keys[1].identity(),
	}, fix.root))
	early := &appendLog{}
	if _, err := st.PutRequest(ctx, "p1", badReq, early.call); !errors.Is(err, approval.ErrBadSignature) || early.calls != 0 {
		t.Fatalf("request identity calls %d err %v", early.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approval_requests`); n != 0 {
		t.Fatalf("requests %d", n)
	}

	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	ap := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, reqEnv), ap.call)
	if err != nil {
		t.Fatal(err)
	}
	badAp := mustEnvelope(t, signApproval(t, fix.keys[0], reqEnv, fix.root, fix.keys[1].identity()))
	if _, err := st.PutApproval(ctx, reqID, badAp, ap.call); !errors.Is(err, approval.ErrBadSignature) || ap.calls != 1 {
		t.Fatalf("approval identity %v", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approvals`); n != 0 {
		t.Fatalf("approvals %d", n)
	}
	called := false
	badRev := mustEnvelope(t, signRevocation(t, fix.keys[0], reqEnv, fix.root, fix.keys[1].identity()))
	err = st.PutRevocation(ctx, "missing", badRev, func(context.Context) (uint64, error) {
		called = true
		return 1, nil
	})
	if called || !errors.Is(err, approval.ErrBadSignature) {
		t.Fatalf("revocation identity called %v err %v", called, err)
	}
}

func TestApprovalWrongTrustRoot(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	badRoot := "sha256:" + strings.Repeat("ab", 32)
	if _, err := st.PutTrust(ctx, badRoot, fix.envelope); !errors.Is(err, trust.ErrWrongRoot) {
		t.Fatalf("wrong root %v", err)
	}
	version, envelope, ok, err := st.CurrentTrust(ctx)
	if err != nil || ok || version != 0 || envelope != nil {
		t.Fatalf("current after reject %d %v %v %d", version, ok, err, len(envelope))
	}
	putTrust(t, ctx, st, fix)
	again, err := st.PutTrust(ctx, fix.root, fix.envelope)
	if err != nil || again != 1 {
		t.Fatalf("idempotent trust %d %v", again, err)
	}
	if _, err := st.PutTrust(ctx, badRoot, fix.envelope); !errors.Is(err, trust.ErrWrongRoot) {
		t.Fatalf("replay wrong root %v", err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM trust_versions`); n != 1 {
		t.Fatalf("trust rows %d", n)
	}

	skip := fix.doc
	skip.Version = 3
	skip.PreviousDigest = fix.root
	raw, err := trust.Marshal(&skip)
	if err != nil {
		t.Fatal(err)
	}
	signed := raw
	for _, k := range fix.keys[:2] {
		signed, err = trust.Sign(signed, k.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.PutTrust(ctx, fix.root, signed); !errors.Is(err, trust.ErrSkippedVersion) {
		t.Fatalf("skipped version %v", err)
	}

	payload2, err := trust.Update(fix.payload, trust.Document{
		Log: fix.doc.Log, TimeSources: fix.doc.TimeSources,
		Approvers: fix.doc.Approvers, Policy: fix.doc.Policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	next := payload2
	for _, k := range fix.keys[:2] {
		next, err = trust.Sign(next, k.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	version, err = st.PutTrust(ctx, fix.root, next)
	if err != nil || version != 2 {
		t.Fatalf("version 2 %d %v", version, err)
	}
	version, envelope, ok, err = st.CurrentTrust(ctx)
	if err != nil || !ok || version != 2 || !bytes.Equal(envelope, next) {
		t.Fatalf("current v2 %d %v %v equal %v", version, ok, err, bytes.Equal(envelope, next))
	}

	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	var digest []byte
	if err := conn.QueryRow(ctx, `SELECT digest FROM trust_versions WHERE version = 1`).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(digest, trustPayloadDigest(fix.payload)) {
		t.Fatalf("trust digest %x", digest)
	}

	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	fp := evidence.DigestOf([]byte("finding-a"))
	stale := mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
		TrustDigest: fix.root,
	}, ""))
	staleLog := &appendLog{}
	if _, err := st.PutRequest(ctx, "p1", stale, staleLog.call); !errors.Is(err, approval.ErrTrustMismatch) || staleLog.calls != 0 {
		t.Fatalf("stale trust calls %d err %v", staleLog.calls, err)
	}
	current := trust.Digest(payload2)
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
		TrustDigest: current,
	}, "")), (&appendLog{}).call)
	if err != nil || reqID == "" {
		t.Fatalf("current trust request %s %v", reqID, err)
	}
}

func TestApprovalRebuildThenConsume(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	fp := evidence.DigestOf([]byte("finding-a"))
	reqRaw := mustEnvelope(t, signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root))
	reqID, err := st.PutRequest(ctx, "p1", reqRaw, (&appendLog{}).call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 11, Leaf: []byte("rebuilt-leaf"), Kind: KindConsumption, RequestID: reqID,
	}}); err != nil {
		t.Fatal(err)
	}
	called := false
	err = st.Consume(ctx, reqID, []byte("rebuilt-leaf"), func(context.Context) (uint64, error) {
		called = true
		return 12, nil
	})
	if called || !errors.Is(err, ErrConsumed) {
		t.Fatalf("consume after rebuild called %v err %v", called, err)
	}
}

// The log predicate names the statement digest. Rebuild must store the
// consumption under the envelope id, or a second consume of that id succeeds.
func TestApprovalRebuildByStatementDigest(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	fp := evidence.DigestOf([]byte("finding-b"))
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
	}, fix.root)
	reqRaw := mustEnvelope(t, reqEnv)
	reqID, err := st.PutRequest(ctx, "p1", reqRaw, (&appendLog{}).call)
	if err != nil {
		t.Fatal(err)
	}
	digest := evidence.DigestOf(reqEnv.Payload)
	if digest == reqID || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("digest %s id %s", digest, reqID)
	}
	leaf := []byte("consumption-from-log")
	if _, err := st.Rebuild(ctx, []Entry{{
		Index: 3, Leaf: leaf, Kind: KindConsumption, RequestID: digest,
	}}); err != nil {
		t.Fatal(err)
	}
	called := false
	err = st.Consume(ctx, reqID, []byte("second-leaf"), func(context.Context) (uint64, error) {
		called = true
		return 4, nil
	})
	if called || !errors.Is(err, ErrConsumed) {
		t.Fatalf("consume after digest rebuild called %v err %v", called, err)
	}
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	var gotID string
	var gotLeaf []byte
	if err := conn.QueryRow(ctx, `SELECT request_id, leaf FROM consumptions`).Scan(&gotID, &gotLeaf); err != nil {
		t.Fatal(err)
	}
	if gotID != reqID || !bytes.Equal(gotLeaf, leaf) {
		t.Fatalf("consumption id %s leaf %q", gotID, gotLeaf)
	}
}

func TestApprovalRevocation(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	fp := evidence.DigestOf([]byte("finding-a"))
	reqEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "low",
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
	if err := st.Consume(ctx, reqID, []byte("used"), func(context.Context) (uint64, error) {
		return 4, nil
	}); err != nil {
		t.Fatal(err)
	}
	rev := mustEnvelope(t, signRevocation(t, fix.keys[1], reqEnv, fix.root, approval.Identity{}))
	calls := 0
	if err := st.PutRevocation(ctx, apID, rev, func(context.Context) (uint64, error) {
		calls++
		return 8, nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("append calls %d", calls)
	}
	if err := st.PutRevocation(ctx, apID, rev, func(context.Context) (uint64, error) {
		calls++
		return 9, nil
	}); !errors.Is(err, ErrConflict) || calls != 1 {
		t.Fatalf("second revocation calls %d err %v", calls, err)
	}
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	var gotID string
	var leaf []byte
	var index int64
	if err := conn.QueryRow(ctx, `SELECT request_id, leaf, log_index FROM revocations`).Scan(&gotID, &leaf, &index); err != nil {
		t.Fatal(err)
	}
	if gotID != reqID || index != 8 || !bytes.Equal(leaf, rev) {
		t.Fatalf("revocation %s %d equal %v", gotID, index, bytes.Equal(leaf, rev))
	}

	callsBefore := calls
	unknown := mustEnvelope(t, signApprovalDigestRevocation(t, fix.keys[0], "sha256:"+strings.Repeat("cd", 32), fix.root))
	err = st.PutRevocation(ctx, apID, unknown, func(context.Context) (uint64, error) {
		calls++
		return 10, nil
	})
	if err == nil || calls != callsBefore {
		t.Fatalf("unknown revocation calls %d err %v", calls, err)
	}
}

func signApprovalDigest(t *testing.T, k approvalKey, requestDigest, trustDigest string) *evidence.Envelope {
	t.Helper()
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: requestDigest, TrustDigest: trustDigest, Approver: k.identity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(k.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func signApprovalDigestRevocation(t *testing.T, k approvalKey, requestDigest, trustDigest string) *evidence.Envelope {
	t.Helper()
	st, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: requestDigest, TrustDigest: trustDigest, Approver: k.identity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(k.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func trustSeverities(t *testing.T, sevs ...string) trustFixture {
	t.Helper()
	keys := make([]approvalKey, len(sevs))
	approvers := make([]trust.Approver, len(sevs))
	for i, sev := range sevs {
		keys[i] = newApprovalKey(t, i)
		approvers[i] = keys[i].signer.Approver(keys[i].id, keys[i].issuer, keys[i].subject, sev)
	}
	doc := trust.Document{
		Log:         trust.Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	}
	payload, err := trust.Init(doc)
	if err != nil {
		t.Fatal(err)
	}
	signed := payload
	for _, k := range keys {
		signed, err = trust.Sign(signed, k.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	root := trust.Digest(payload)
	if err := trust.VerifyChain([][]byte{signed}, root); err != nil {
		t.Fatal(err)
	}
	return trustFixture{doc: doc, payload: payload, envelope: signed, root: root, keys: keys}
}

func TestApprovalPathBinding(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := newTrustFixture(t)
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	req1 := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-1")), Severity: "low",
	}, fix.root)
	req2 := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-2")), Severity: "low",
	}, fix.root)
	wrote := &appendLog{}
	id1, err := st.PutRequest(ctx, "p1", mustEnvelope(t, req1), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := st.PutRequest(ctx, "p1", mustEnvelope(t, req2), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	ap2 := mustEnvelope(t, signApproval(t, fix.keys[1], req2, fix.root, approval.Identity{}))
	if _, err := st.PutApproval(ctx, id1, ap2, wrote.call); !errors.Is(err, ErrTarget) || wrote.calls != 2 {
		t.Fatalf("cross approval calls %d err %v", wrote.calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM approvals`); n != 0 {
		t.Fatalf("approvals %d", n)
	}
	ap1 := mustEnvelope(t, signApproval(t, fix.keys[1], req1, fix.root, approval.Identity{}))
	apID, err := st.PutApproval(ctx, id1, ap1, wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutApproval(ctx, id2, ap1, wrote.call); !errors.Is(err, ErrTarget) || wrote.calls != 3 {
		t.Fatalf("same bytes, other request %v", err)
	}
	rev2 := mustEnvelope(t, signRevocation(t, fix.keys[1], req2, fix.root, approval.Identity{}))
	calls := 0
	err = st.PutRevocation(ctx, apID, rev2, func(context.Context) (uint64, error) {
		calls++
		return 1, nil
	})
	if !errors.Is(err, ErrTarget) || calls != 0 {
		t.Fatalf("cross revocation calls %d err %v", calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); n != 0 {
		t.Fatalf("revocations %d", n)
	}
}

func TestApprovalUnderpoweredRevocation(t *testing.T) {
	ctx := context.Background()
	_, _, st := openReady(t, ctx)
	fix := trustSeverities(t, "critical", "low", "critical")
	if err := st.CreateProject(ctx, "p1", "one"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, fix)
	req := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: evidence.DigestOf([]byte("finding-crit")), Severity: "critical",
	}, fix.root)
	wrote := &appendLog{}
	reqID, err := st.PutRequest(ctx, "p1", mustEnvelope(t, req), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	apID, err := st.PutApproval(ctx, reqID, mustEnvelope(t, signApproval(t, fix.keys[2], req, fix.root, approval.Identity{})), wrote.call)
	if err != nil {
		t.Fatal(err)
	}
	weak := mustEnvelope(t, signRevocation(t, fix.keys[1], req, fix.root, approval.Identity{}))
	calls := 0
	err = st.PutRevocation(ctx, apID, weak, func(context.Context) (uint64, error) {
		calls++
		return 3, nil
	})
	if !errors.Is(err, ErrRevocationDenied) || calls != 0 {
		t.Fatalf("under-powered calls %d err %v", calls, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM revocations`); n != 0 {
		t.Fatalf("revocations %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM statement_pending`); n != 0 {
		t.Fatalf("pending %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM log_entries WHERE kind = 'revocation'`); n != 0 {
		t.Fatalf("revocation log entries %d", n)
	}
	strong := mustEnvelope(t, signRevocation(t, fix.keys[2], req, fix.root, approval.Identity{}))
	if err := st.PutRevocation(ctx, apID, strong, func(context.Context) (uint64, error) {
		calls++
		return 4, nil
	}); err != nil || calls != 1 {
		t.Fatalf("critical revocation calls %d err %v", calls, err)
	}
}
