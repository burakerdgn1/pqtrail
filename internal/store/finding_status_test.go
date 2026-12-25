package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/cbom"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
)

// The stored time of a scan is the earliest cosignature by a witness the trust
// file lists. The report's own time only has to agree with it (İ1-01).
func TestFindingStatusEvidenceTime(t *testing.T) {
	at := time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC)
	listed := func(when time.Time) verify.WitnessStamp {
		return verify.WitnessStamp{Name: "w", VKey: "listed", Time: when}
	}
	foreign := func(when time.Time) verify.WitnessStamp {
		return verify.WitnessStamp{Name: "w", VKey: "foreign", Time: when}
	}
	verified := func(predicate string, stamps ...verify.WitnessStamp) *verify.Verified {
		return &verify.Verified{
			Checkpoint: &verify.Checkpoint{Witnesses: stamps},
			Statements: map[string]*verify.Statement{verify.EntryReport: {Predicate: []byte(predicate)}},
		}
	}
	const recorded = `{"evidenceTime":"2026-03-01T23:50:00Z"}`
	for name, v := range map[string]*verify.Verified{
		"one witness":           verified(recorded, listed(at)),
		"later one added":       verified(recorded, listed(at), listed(at.Add(20*time.Minute))),
		"later one first":       verified(recorded, listed(at.Add(20*time.Minute)), listed(at)),
		"earlier foreign stamp": verified(recorded, foreign(at.Add(-time.Hour)), listed(at)),
		"report one hour older": verified(`{"evidenceTime":"2026-03-01T22:50:00Z"}`, listed(at)),
	} {
		got := scanDecisionTime(v, []string{"listed"})
		if got == nil || !got.Equal(at) {
			t.Fatalf("%s: witness %v, want %s", name, got, at)
		}
	}
	for name, v := range map[string]*verify.Verified{
		"offset":                verified(`{"evidenceTime":"2026-03-01T23:50:00+00:00"}`, listed(at)),
		"fraction":              verified(`{"evidenceTime":"2026-03-01T23:50:00.5Z"}`, listed(at)),
		"empty":                 verified(`{"evidenceTime":""}`, listed(at)),
		"absent":                verified(`{}`, listed(at)),
		"no witness":            verified(recorded),
		"unlisted witness only": verified(recorded, foreign(at)),
		"report after witness":  verified(`{"evidenceTime":"2026-03-01T23:50:01Z"}`, listed(at)),
		"report too old":        verified(`{"evidenceTime":"2026-03-01T22:49:59Z"}`, listed(at)),
		"no report":             {Checkpoint: &verify.Checkpoint{Witnesses: []verify.WitnessStamp{listed(at)}}},
		"nothing":               {},
	} {
		if got := scanDecisionTime(v, []string{"listed"}); got != nil {
			t.Fatalf("%s: accepted with time %s", name, got)
		}
	}
	if got := scanDecisionTime(verified(recorded, listed(at)), nil); got != nil {
		t.Fatalf("no time source listed, got %s", got)
	}
}

// The server is configured with the demo witness, but the stored trust file
// does not list it in timeSources: its cosignature dates nothing.
func TestIngestIgnoresWitnessOutsideTimeSources(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	dir := filepath.Join("..", "..", "demo", "wasm-verify")
	text := func(name string) string { return strings.TrimSpace(string(readDemo(t, filepath.Join(dir, name)))) }
	if err := st.CreateProject(ctx, "f4demo", "f4 demo"); err != nil {
		t.Fatal(err)
	}
	putTrust(t, ctx, st, trustWithSeverities(t, []string{"critical", "critical", "critical"}, 2))
	if _, err := st.IngestScan(ctx, IngestScan{
		ProjectID: "f4demo", Uploader: "demo", Package: readDemo(t, filepath.Join(dir, "f4-package.json")),
		Ed25519PEM: text("f4-ed25519.pub") + "\n", MLDSA65PEM: text("f4-mldsa65.pub") + "\n", CheckpointVerifierKey: text("f4-checkpoint.vkey"),
		TrustRoot: text("f4-trust-root"), Witnesses: []string{text("f4-witness.vkey")}, Now: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	var stored *time.Time
	if err := conn.QueryRow(ctx, `SELECT witness_time FROM scans WHERE project_id = 'f4demo'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != nil {
		t.Fatalf("an unlisted witness dated the scan: %s", stored)
	}
}

func TestFindingStatusOneApprovalRow(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	at := time.Now().UTC()
	insertProjectAsset(t, ctx, conn, "p1", "demo", "a1", "asset-1")
	insertScanRow(t, ctx, conn, "s1", "p1", at, nil)
	fp := evidence.DigestOf([]byte("critical-one-row"))
	insertFindingRow(t, ctx, conn, "f-one", "p1", fp, "a1", "s1", "o-one", "critical", true)
	mustExec(t, ctx, conn, `
INSERT INTO approval_requests (id, kind, fingerprint, expires_at, project_id)
VALUES ('req-one', 'risk-acceptance', $1, $2, 'p1')`, fp, at.Add(24*time.Hour))
	mustExec(t, ctx, conn, `
INSERT INTO approvals (id, request_id, approver, envelope)
VALUES ('ap-one', 'req-one', 'approver', $1)`, []byte("env"))
	wantFindingStatus(t, ctx, st, "f-one", "open")
	if got := findingStatus(t, ctx, conn, "f-one"); got == "accepted" {
		t.Fatal("view accepted one approval row")
	}
	if _, err := st.FindingStatus(ctx, "missing"); !errors.Is(err, ErrUnknownFinding) {
		t.Fatalf("unknown finding %v", err)
	}
}

func TestFindingStatusQuorumAndWitnessDay(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()

	// criticalApprovers is 3, not a hardcoded 2. The fifth approver is low
	// and must not count toward a critical finding.
	fix := trustWithSeverities(t, []string{"critical", "critical", "critical", "critical", "low"}, 3)
	putTrust(t, ctx, st, fix)
	log := &appendLog{}
	witness := time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC)
	insertProjectAsset(t, ctx, conn, "pq", "quorum", "aq", "asset-q")
	insertScanRow(t, ctx, conn, "sq", "pq", witness, &witness)

	fpShort := evidence.DigestOf([]byte("critical-short"))
	insertFindingRow(t, ctx, conn, "f-short", "pq", fpShort, "aq", "sq", "o-short", "critical", true)
	storeRisk(t, ctx, st, log, fix, "pq", fpShort, "critical", "2026-01-01", "2026-03-01", "one short of quorum", 1, 2)
	wantFindingStatus(t, ctx, st, "f-short", "open")

	fpFull := evidence.DigestOf([]byte("critical-full"))
	insertFindingRow(t, ctx, conn, "f-full", "pq", fpFull, "aq", "sq", "o-full", "critical", true)
	storeRisk(t, ctx, st, log, fix, "pq", fpFull, "critical", "2026-01-01", "2026-03-01", "full quorum", 1, 2, 3)
	wantFindingStatus(t, ctx, st, "f-full", "accepted")

	fpLow := evidence.DigestOf([]byte("critical-low"))
	insertFindingRow(t, ctx, conn, "f-low", "pq", fpLow, "aq", "sq", "o-low", "critical", true)
	storeRisk(t, ctx, st, log, fix, "pq", fpLow, "critical", "2026-01-01", "2026-03-01", "low approver", 4)
	wantFindingStatus(t, ctx, st, "f-low", "open")

	fpMix := evidence.DigestOf([]byte("critical-mix"))
	insertFindingRow(t, ctx, conn, "f-mix", "pq", fpMix, "aq", "sq", "o-mix", "critical", true)
	storeRisk(t, ctx, st, log, fix, "pq", fpMix, "critical", "2026-01-01", "2026-03-01", "low does not fill quorum", 1, 2, 4)
	wantFindingStatus(t, ctx, st, "f-mix", "open")

	// Witness day equals expires. scanned_at and the wall clock are later,
	// and expires_at is midnight at the start of that day, so expires_at > now()
	// is already false.
	day := time.Date(2026, 3, 1, 23, 0, 0, 0, time.UTC)
	if !time.Now().After(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("fixture no longer shows that now() is past the expiry midnight")
	}
	insertProjectAsset(t, ctx, conn, "pd", "day", "ad", "asset-d")
	insertScanRow(t, ctx, conn, "sd", "pd", time.Now().UTC(), &day)
	fpDay := evidence.DigestOf([]byte("expires-today"))
	insertFindingRow(t, ctx, conn, "f-day", "pd", fpDay, "ad", "sd", "o-day", "high", true)
	dayID, _, _ := storeRisk(t, ctx, st, log, fix, "pd", fpDay, "high", "2026-01-01", "2026-03-01", "inclusive expiry day", 1)
	var clockExpired bool
	if err := conn.QueryRow(ctx, `SELECT expires_at <= now() FROM approval_requests WHERE id = $1`, dayID).Scan(&clockExpired); err != nil {
		t.Fatal(err)
	}
	if !clockExpired {
		t.Fatal("expires_at is still after now()")
	}
	wantFindingStatus(t, ctx, st, "f-day", "accepted")

	next := time.Date(2026, 3, 2, 0, 0, 1, 0, time.UTC)
	insertProjectAsset(t, ctx, conn, "pn", "next", "an", "asset-n")
	insertScanRow(t, ctx, conn, "sn", "pn", time.Now().UTC(), &next)
	fpNext := evidence.DigestOf([]byte("expires-yesterday"))
	insertFindingRow(t, ctx, conn, "f-next", "pn", fpNext, "an", "sn", "o-next", "high", true)
	storeRisk(t, ctx, st, log, fix, "pn", fpNext, "high", "2026-01-01", "2026-03-01", "day after expiry", 1)
	wantFindingStatus(t, ctx, st, "f-next", "expired")

	fpShared := evidence.DigestOf([]byte("other-project"))
	insertProjectAsset(t, ctx, conn, "p-here", "here", "ah", "asset-h")
	insertScanRow(t, ctx, conn, "sh", "p-here", witness, &witness)
	insertFindingRow(t, ctx, conn, "f-here", "p-here", fpShared, "ah", "sh", "o-here", "high", true)
	insertProjectAsset(t, ctx, conn, "p-else", "else", "ae", "asset-e")
	insertScanRow(t, ctx, conn, "se", "p-else", witness, &witness)
	insertFindingRow(t, ctx, conn, "f-else", "p-else", fpShared, "ae", "se", "o-else", "high", true)
	storeRisk(t, ctx, st, log, fix, "p-else", fpShared, "high", "2026-01-01", "2026-03-01", "other project", 1)
	wantFindingStatus(t, ctx, st, "f-else", "accepted")
	wantFindingStatus(t, ctx, st, "f-here", "open")

	fpNull := evidence.DigestOf([]byte("null-project"))
	insertFindingRow(t, ctx, conn, "f-null", "p-here", fpNull, "ah", "sh", "o-null", "high", true)
	nullEnv := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fpNull, Severity: "high",
		Issued: "2026-01-01", Expires: "2026-03-01", Reason: "null project",
	}, fix.root)
	nullRaw := mustEnvelope(t, nullEnv)
	nullAp := mustEnvelope(t, signApproval(t, fix.keys[1], nullEnv, fix.root, approval.Identity{}))
	mustExec(t, ctx, conn, `
INSERT INTO approval_requests (id, kind, fingerprint, expires_at, project_id, envelope, requester)
VALUES ($1, 'risk-acceptance', $2, $3, NULL, $4, $5)`,
		envelopeID(nullRaw), fpNull, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), nullRaw, fix.keys[0].id)
	mustExec(t, ctx, conn, `
INSERT INTO approvals (id, request_id, approver, envelope, request_digest)
VALUES ($1, $2, $3, $4, $5)`,
		envelopeID(nullAp), envelopeID(nullRaw), fix.keys[1].id, nullAp, evidence.DigestOf(nullEnv.Payload))
	wantFindingStatus(t, ctx, st, "f-null", "open")

	insertProjectAsset(t, ctx, conn, "p0", "notime", "a0", "asset-0")
	insertScanRow(t, ctx, conn, "s0", "p0", time.Now().UTC(), nil)
	fp0 := evidence.DigestOf([]byte("no-witness"))
	insertFindingRow(t, ctx, conn, "f0", "p0", fp0, "a0", "s0", "o0", "high", true)
	storeRisk(t, ctx, st, log, fix, "p0", fp0, "high", "2026-12-01", "2026-12-31", "null witness", 1)
	wantFindingStatus(t, ctx, st, "f0", "open")

	insertProjectAsset(t, ctx, conn, "pg", "gone", "ag", "asset-g")
	insertScanRow(t, ctx, conn, "sg1", "pg", witness, &witness)
	fpGone := evidence.DigestOf([]byte("accepted-gone"))
	insertFindingRow(t, ctx, conn, "f-gone", "pg", fpGone, "ag", "sg1", "o-gone", "high", true)
	later := witness.Add(time.Hour)
	insertScanRow(t, ctx, conn, "sg2", "pg", later, &witness)
	storeRisk(t, ctx, st, log, fix, "pg", fpGone, "high", "2026-01-01", "2026-03-01", "accepted without observation", 1)
	wantFindingStatus(t, ctx, st, "f-gone", "accepted")
}

func TestF4DemoPackageFindingStatus(t *testing.T) {
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()

	dir := filepath.Join("..", "..", "demo", "wasm-verify")
	pkgRaw := readDemo(t, filepath.Join(dir, "f4-package.json"))
	ed := string(readDemo(t, filepath.Join(dir, "f4-ed25519.pub")))
	ml := string(readDemo(t, filepath.Join(dir, "f4-mldsa65.pub")))
	checkpoint := strings.TrimSpace(string(readDemo(t, filepath.Join(dir, "f4-checkpoint.vkey"))))
	witness := strings.TrimSpace(string(readDemo(t, filepath.Join(dir, "f4-witness.vkey"))))
	root := strings.TrimSpace(string(readDemo(t, filepath.Join(dir, "f4-trust-root"))))
	pkg, err := verify.ParsePackage(pkgRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, "f4demo", "f4 demo"); err != nil {
		t.Fatal(err)
	}
	for _, blob := range pkg.Trust {
		if _, err := st.PutTrust(ctx, root, blob); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.IngestScan(ctx, IngestScan{
		ProjectID: "f4demo", Uploader: "demo", Package: pkgRaw,
		Ed25519PEM: ed, MLDSA65PEM: ml, CheckpointVerifierKey: checkpoint,
		TrustRoot: root, Witnesses: []string{witness}, Now: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}

	log := &appendLog{}
	var requestID string
	var approvals [][]byte
	for _, raw := range pkg.Decisions {
		env, err := evidence.ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		statement, err := evidence.ParseStatement(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		switch statement.PredicateType {
		case approval.PredicateRequest:
			requestID, err = st.PutRequest(ctx, "f4demo", raw, log.call)
			if err != nil {
				t.Fatal(err)
			}
		case approval.PredicateApproval:
			approvals = append(approvals, raw)
		default:
			t.Fatalf("decision %s", statement.PredicateType)
		}
	}
	if requestID == "" || len(approvals) == 0 {
		t.Fatalf("request %q approvals %d", requestID, len(approvals))
	}
	for _, raw := range approvals {
		if _, err := st.PutApproval(ctx, requestID, raw, log.call); err != nil {
			t.Fatal(err)
		}
	}

	verified := demoVerified(t, string(pkgRaw), ed, ml, checkpoint, root, witness)
	when, err := verify.DecisionTimeFrom(verified, verify.DefaultMaxEvidenceSkew, []string{witness})
	if err != nil {
		t.Fatal(err)
	}
	var stored *time.Time
	if err := conn.QueryRow(ctx, `SELECT witness_time FROM scans WHERE project_id = 'f4demo'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == nil || !stored.UTC().Equal(when) {
		t.Fatalf("stored witness %v want %s", stored, when)
	}

	refs := packageFindingRefs(t, verified)
	doc, digest := demoTrust(t, verified)
	reqs, apprs, revs, cons := splitDemoDecisions(t, verified)
	outcomes, err := approval.Evaluate(approval.Input{
		Trust: doc, TrustDigest: digest, Time: when,
		Findings: refs, Requests: reqs, Approvals: apprs, Revocations: revs, Consumptions: cons,
	})
	if err != nil {
		t.Fatal(err)
	}
	var hit *approval.Outcome
	for i := range outcomes {
		if outcomes[i].Kind == approval.KindRiskAcceptance && outcomes[i].Status == approval.StatusAccepted {
			hit = &outcomes[i]
			break
		}
	}
	if hit == nil {
		t.Fatalf("evaluate did not accept a risk finding: %+v", outcomes)
	}
	if hit.CurrentSeverity != "critical" {
		t.Fatalf("demo finding severity %s", hit.CurrentSeverity)
	}
	var id string
	if err := conn.QueryRow(ctx, `SELECT id FROM findings WHERE project_id = 'f4demo' AND fingerprint = $1`, hit.Fingerprint).Scan(&id); err != nil {
		t.Fatal(err)
	}
	wantFindingStatus(t, ctx, st, id, "accepted")

	assets, next, err := st.ListAssetRecords(ctx, "f4demo", "", 100)
	if err != nil || next != "" {
		t.Fatalf("f4 assets %+v next %q %v", assets, next, err)
	}
	if len(assets) == 0 {
		t.Fatal("f4 package listed no cryptographic assets")
	}
	for _, a := range assets {
		if strings.HasPrefix(a.StableID, "file:") {
			t.Fatalf("f4 file component listed as inventory asset %+v", a)
		}
		if a.Resolution != "resolved" {
			t.Fatalf("f4 crypto asset resolution %+v", a)
		}
	}
}

func demoVerified(t *testing.T, pkg, ed, ml, checkpoint, root, witness string) *verify.Verified {
	t.Helper()
	raw, err := json.Marshal(struct {
		Package     string   `json:"package"`
		Ed25519     string   `json:"ed25519"`
		MLDSA65     string   `json:"mldsa65"`
		Checkpoint  string   `json:"checkpoint"`
		Witnesses   []string `json:"witnesses"`
		TrustRoot   string   `json:"trustRoot"`
		AllowLegacy bool     `json:"allowLegacy"`
	}{
		Package: pkg, Ed25519: ed, MLDSA65: ml, Checkpoint: checkpoint,
		Witnesses: []string{witness}, TrustRoot: root,
	})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verify.OpenVerified(raw)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func demoTrust(t *testing.T, v *verify.Verified) (*trust.Document, string) {
	t.Helper()
	if len(v.Trust) == 0 {
		t.Fatal("no trust")
	}
	payload, doc, err := parseTrustEnvelope(v.Trust[len(v.Trust)-1])
	if err != nil {
		t.Fatal(err)
	}
	return doc, trust.Digest(payload)
}

func splitDemoDecisions(t *testing.T, v *verify.Verified) (req, appr, rev, cons []*evidence.Envelope) {
	t.Helper()
	for _, d := range v.Decisions {
		if d.Envelope == nil {
			t.Fatal("nil decision")
		}
		st, err := evidence.ParseStatement(d.Envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		switch st.PredicateType {
		case approval.PredicateRequest:
			req = append(req, d.Envelope)
		case approval.PredicateApproval:
			appr = append(appr, d.Envelope)
		case approval.PredicateRevocation:
			rev = append(rev, d.Envelope)
		case approval.PredicateConsumption:
			cons = append(cons, d.Envelope)
		default:
			t.Fatalf("decision %s", st.PredicateType)
		}
	}
	return req, appr, rev, cons
}

func packageFindingRefs(t *testing.T, v *verify.Verified) []approval.FindingRef {
	t.Helper()
	bom, err := cbom.Parse(v.Artifacts[verify.EntryCBOM])
	if err != nil {
		t.Fatal(err)
	}
	results, err := policyResults(v.Artifacts[verify.EntryEvaluation])
	if err != nil {
		t.Fatal(err)
	}
	byRef, err := componentsByRef(bom)
	if err != nil {
		t.Fatal(err)
	}
	var out []approval.FindingRef
	seen := map[string]bool{}
	for _, res := range results {
		if res == nil {
			continue
		}
		for _, f := range res.Findings {
			c, ok := byRef[f.AssetRef]
			if !ok {
				t.Fatalf("asset %s", f.AssetRef)
			}
			fp, err := fingerprintOf(c, f.RuleID)
			if errors.Is(err, errUnstamped) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if seen[fp] {
				continue
			}
			seen[fp] = true
			out = append(out, approval.FindingRef{Fingerprint: fp, Severity: f.Severity, Deadline: f.Deadline})
		}
	}
	return out
}

func readDemo(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- fixed demo sample under demo/wasm-verify
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func trustWithSeverities(t *testing.T, severities []string, critical int) trustFixture {
	t.Helper()
	keys := make([]approvalKey, len(severities))
	approvers := make([]trust.Approver, len(keys))
	for i := range keys {
		keys[i] = newApprovalKey(t, i)
		approvers[i] = keys[i].signer.Approver(keys[i].id, keys[i].issuer, keys[i].subject, severities[i])
	}
	doc := trust.Document{
		Log:         trust.Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: critical, MaxDays: 90},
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

func storeRisk(t *testing.T, ctx context.Context, st *Store, log *appendLog, fix trustFixture, project, fp, severity, issued, expires, reason string, approvers ...int) (string, *evidence.Envelope, []string) {
	t.Helper()
	env := signRequest(t, fix.keys[0], approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: severity,
		Issued: issued, Expires: expires, Reason: reason,
	}, fix.root)
	id, err := st.PutRequest(ctx, project, mustEnvelope(t, env), log.call)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, i := range approvers {
		ap := signApproval(t, fix.keys[i], env, fix.root, approval.Identity{})
		apID, err := st.PutApproval(ctx, id, mustEnvelope(t, ap), log.call)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, apID)
	}
	return id, env, ids
}

func revokeRisk(t *testing.T, ctx context.Context, st *Store, log *appendLog, fix trustFixture, req *evidence.Envelope, approvalID string, revoker int) {
	t.Helper()
	raw := mustEnvelope(t, signRevocation(t, fix.keys[revoker], req, fix.root, approval.Identity{}))
	if err := st.PutRevocation(ctx, approvalID, raw, log.call); err != nil {
		t.Fatal(err)
	}
}

func insertProjectAsset(t *testing.T, ctx context.Context, conn *pgx.Conn, project, name, asset, stable string) {
	t.Helper()
	mustExec(t, ctx, conn, `INSERT INTO projects (id, name) VALUES ($1, $2)`, project, name)
	mustExec(t, ctx, conn, `INSERT INTO assets (id, project_id, stable_id) VALUES ($1, $2, $3)`, asset, project, stable)
}

func insertScanRow(t *testing.T, ctx context.Context, conn *pgx.Conn, id, project string, at time.Time, witness *time.Time) {
	t.Helper()
	body := []byte(id)
	if witness == nil {
		mustExec(t, ctx, conn, `
INSERT INTO scans (id, project_id, commit_sha, cbom_digest, evidence_package, uploader, scanned_at)
VALUES ($1, $2, 'sha', $3, $4, 'uploader', $5)`, id, project, body, body, at)
		return
	}
	mustExec(t, ctx, conn, `
INSERT INTO scans (id, project_id, commit_sha, cbom_digest, evidence_package, uploader, scanned_at, witness_time)
VALUES ($1, $2, 'sha', $3, $4, 'uploader', $5, $6)`, id, project, body, body, at, *witness)
}

func insertFindingRow(t *testing.T, ctx context.Context, conn *pgx.Conn, id, project, fp, asset, scan, obsID, severity string, observe bool) {
	t.Helper()
	mustExec(t, ctx, conn, `
INSERT INTO findings (id, project_id, fingerprint, rule_id, asset_id, first_scan_id, last_scan_id)
VALUES ($1, $2, $3, 'rule', $4, $5, $5)`, id, project, fp, asset, scan)
	if !observe {
		return
	}
	mustExec(t, ctx, conn, `
INSERT INTO finding_observations (id, finding_id, scan_id, severity, policy_digest)
VALUES ($1, $2, $3, $4, $5)`, obsID, id, scan, severity, []byte{1})
}

func wantFindingStatus(t *testing.T, ctx context.Context, st *Store, id, want string) {
	t.Helper()
	got, err := st.FindingStatus(ctx, id)
	if err != nil || got != want {
		t.Fatalf("%s status %q err %v, want %q", id, got, err, want)
	}
}
