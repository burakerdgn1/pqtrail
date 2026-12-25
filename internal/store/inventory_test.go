package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/cbom"
	"pqtrail/internal/evidence"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/policy"
	"pqtrail/internal/rbac"
	"pqtrail/internal/verify"
)

const snippetDigest = "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"

func TestIngestRejectsCorruptPackage(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	pkg := mustPackage(t, keys, oneFinding(t, "asset-a", "RULE-A", digestOf("rule-a"), "", false))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkg, inventoryNow)); err == nil || !strings.Contains(err.Error(), "unknown project") {
		t.Fatal(err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM scans`); n != 0 {
		t.Fatalf("scans %d", n)
	}
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(pkg)
	bad[len(bad)/2] ^= 0x01
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", bad, inventoryNow)); err == nil || !strings.Contains(err.Error(), "store: verify") {
		t.Fatal(err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM scans`); n != 0 {
		t.Fatalf("scans after corrupt package %d", n)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM findings`); n != 0 {
		t.Fatalf("findings %d", n)
	}
}

func TestFindingStatusNewAndResolved(t *testing.T) {
	ctx, st, app := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	wrong := digestOf("other-body")
	compA := codeAsset("asset-a", wrong)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	scanA := specFrom(t, compA, "RULE-A", "")
	pkgA := mustPackage(t, keys, scanA)

	contentB := digestOf("rule-b-body")
	compB := codeAsset("asset-b", contentB)
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	scanB := specFrom(t, compB, "RULE-B", "2030-12-31")
	pkgB := mustPackage(t, keys, scanB)

	idA := keyedID("proj", fpA)
	idB := keyedID("proj", fpB)
	now1 := inventoryNow
	now2 := inventoryNow.Add(time.Hour)
	inA := ingestInput(keys, "proj", pkgA, now1)
	gotA, err := st.IngestScan(ctx, inA)
	if err != nil {
		t.Fatal(err)
	}
	sumA := sha256.Sum256(pkgA)
	if gotA != hex.EncodeToString(sumA[:]) {
		t.Fatalf("scan id %s", gotA)
	}
	again, err := st.IngestScan(ctx, inA)
	if err != nil || again != gotA {
		t.Fatalf("second ingest %s %v", again, err)
	}
	if n := countQuery(t, ctx, st, `SELECT count(*) FROM scans`); n != 1 {
		t.Fatalf("scans after repeat %d", n)
	}
	hist, next, err := st.ListHistory(ctx, "proj", "", 10)
	if err != nil || len(hist) != 0 || next != "" {
		t.Fatalf("history after one scan %q %q %v", hist, next, err)
	}

	gotB, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, now2))
	if err != nil {
		t.Fatal(err)
	}
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	if findingStatus(t, ctx, conn, idA) != "resolved" {
		t.Fatalf("status A %s", findingStatus(t, ctx, conn, idA))
	}
	if findingStatus(t, ctx, conn, idB) != "open" {
		t.Fatalf("status B %s", findingStatus(t, ctx, conn, idB))
	}
	assertScanPair(t, ctx, conn, idA, gotA)
	assertScanPair(t, ctx, conn, idB, gotB)
	assertDeadline(t, ctx, conn, idA, "")
	assertDeadline(t, ctx, conn, idB, "2030-12-31")
	assertPolicyDigest(t, ctx, conn, idA, scanA.policyDigest)
	assertPolicyDigest(t, ctx, conn, idB, scanB.policyDigest)

	var commit, stored []byte
	var when time.Time
	if err := conn.QueryRow(ctx, `SELECT commit_sha, evidence_package, scanned_at FROM scans WHERE id = $1`, gotA).Scan(&commit, &stored, &when); err != nil {
		t.Fatal(err)
	}
	if string(commit) != gotA || !bytes.Equal(stored, pkgA) || !when.Equal(now1) {
		t.Fatalf("scan row commit %s time %s", commit, when)
	}
	projectID, ok, err := st.ProjectForScan(ctx, gotA)
	if err != nil || !ok || projectID != "proj" {
		t.Fatalf("project for scan %s %v %v", projectID, ok, err)
	}
	gotPkg, ok, err := st.EvidencePackage(ctx, gotA)
	if err != nil || !ok || !bytes.Equal(gotPkg, pkgA) {
		t.Fatalf("evidence package %v %v", ok, err)
	}
	if _, ok, err := st.ProjectForScan(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing scan %v %v", ok, err)
	}
	var cbomDig []byte
	if err := conn.QueryRow(ctx, `SELECT cbom_digest FROM scans WHERE id = $1`, gotA).Scan(&cbomDig); err != nil {
		t.Fatal(err)
	}
	sumCBOM := sha256.Sum256(scanA.cbom)
	if !bytes.Equal(cbomDig, sumCBOM[:]) {
		t.Fatal("cbom digest")
	}
	var fp string
	if err := conn.QueryRow(ctx, `SELECT fingerprint FROM findings WHERE id = $1`, idA).Scan(&fp); err != nil || fp != fpA {
		t.Fatalf("stored fingerprint %s %v", fp, err)
	}
	if err := conn.QueryRow(ctx, `SELECT fingerprint FROM findings WHERE id = $1`, idB).Scan(&fp); err != nil || fp != fpB {
		t.Fatalf("computed fingerprint %s %v", fp, err)
	}

	want := []string{idA, idB}
	sort.Strings(want)
	got, next, err := st.ListFindings(ctx, "proj", "", 10)
	if err != nil || next != "" || !reflect.DeepEqual(got, want) {
		t.Fatalf("findings %q next %q %v", got, next, err)
	}
	page, cur, err := st.ListFindings(ctx, "proj", "", 1)
	if err != nil || len(page) != 1 || page[0] != want[0] || cur != want[0] {
		t.Fatalf("page %q cursor %q %v", page, cur, err)
	}
	page, cur, err = st.ListFindings(ctx, "proj", cur, 1)
	if err != nil || len(page) != 1 || page[0] != want[1] || cur != "" {
		t.Fatalf("page2 %q cursor %q %v", page, cur, err)
	}
	hist, next, err = st.ListHistory(ctx, "proj", "", 10)
	if err != nil || next != "" || !reflect.DeepEqual(hist, want) {
		t.Fatalf("history %q next %q %v", hist, next, err)
	}
	scans, _, err := st.ListScans(ctx, "proj", "", 10)
	if err != nil || len(scans) != 2 {
		t.Fatalf("scans %q %v", scans, err)
	}
	assets, _, err := st.ListAssets(ctx, "proj", "", 10)
	if err != nil || !sameIDs(assets, []string{keyedID("proj", "asset-a"), keyedID("proj", "asset-b")}) {
		t.Fatalf("assets %q %v", assets, err)
	}
	var stables []string
	rows, err := conn.Query(ctx, `SELECT stable_id FROM assets WHERE project_id = 'proj' ORDER BY stable_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		stables = append(stables, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil || !reflect.DeepEqual(stables, []string{"asset-a", "asset-b"}) {
		t.Fatalf("stable ids %q %v", stables, err)
	}
}

func TestHistoryOneScanIsEmpty(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	pkg := mustPackage(t, keys, oneFinding(t, "asset-a", "RULE-A", digestOf("rule-a"), "", false))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkg, inventoryNow)); err != nil {
		t.Fatal(err)
	}
	hist, next, err := st.ListHistory(ctx, "proj", "", 10)
	if err != nil || len(hist) != 0 || next != "" {
		t.Fatalf("history %q %q %v", hist, next, err)
	}
}

func TestRebuildKeepsInventory(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	pkgA := mustPackage(t, keys, oneFinding(t, "asset-a", "RULE-A", digestOf("rule-a"), "", false))
	pkgB := mustPackage(t, keys, oneFinding(t, "asset-b", "RULE-B", digestOf("rule-b"), "", false))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	scans := countQuery(t, ctx, st, `SELECT count(*) FROM scans`)
	findings := countQuery(t, ctx, st, `SELECT count(*) FROM findings`)
	obs := countQuery(t, ctx, st, `SELECT count(*) FROM finding_observations`)
	if scans != 2 || findings != 2 || obs != 2 {
		t.Fatalf("before rebuild scans %d findings %d observations %d", scans, findings, obs)
	}
	if _, err := st.Rebuild(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Rebuild(ctx, []Entry{}); err != nil {
		t.Fatal(err)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM scans`); got != scans {
		t.Fatalf("scans %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM findings`); got != findings {
		t.Fatalf("findings %d", got)
	}
	if got := countQuery(t, ctx, st, `SELECT count(*) FROM finding_observations`); got != obs {
		t.Fatalf("observations %d", got)
	}
}

func TestBindingsReturnsProjectRole(t *testing.T) {
	ctx, st, app := openInventory(t)
	if err := st.CreateProject(ctx, "p", "one"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, "q", "two"); err != nil {
		t.Fatal(err)
	}
	conn := mustConnect(t, ctx, app)
	defer func() { _ = conn.Close(ctx) }()
	mustExec(t, ctx, conn, `INSERT INTO principals (id, issuer, subject) VALUES ('ada', 'https://idp.example', 'ada')`)
	mustExec(t, ctx, conn, `INSERT INTO role_bindings (id, principal_id, project_id, role_name) VALUES ('b1', 'ada', 'p', 'viewer')`)
	mustExec(t, ctx, conn, `INSERT INTO principals (id, issuer, subject) VALUES ('bob', 'https://idp.example', 'bob')`)
	mustExec(t, ctx, conn, `INSERT INTO role_bindings (id, principal_id, project_id, role_name) VALUES ('b2', 'bob', 'q', 'admin')`)

	got, err := st.Bindings(ctx, "https://idp.example", "ada")
	if err != nil {
		t.Fatal(err)
	}
	want := []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bindings %+v", got)
	}
	for _, b := range got {
		if b.ProjectID == "q" {
			t.Fatal("other project")
		}
	}
	none, err := st.Bindings(ctx, "https://idp.example", "nobody")
	if err != nil || len(none) != 0 {
		t.Fatalf("unknown principal %+v %v", none, err)
	}
}

var inventoryNow = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func openInventory(t *testing.T) (context.Context, *Store, string) {
	t.Helper()
	ctx := context.Background()
	_, app, st := openReady(t, ctx)
	return ctx, st, app
}

type ingestKeys struct {
	signer *evidence.Signer
	ver    *evidence.Verifier
	ed     string
	ml     string
	vkey   string
}

func newIngestKeys(t *testing.T) ingestKeys {
	t.Helper()
	dir := t.TempDir()
	if err := evidence.GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := evidence.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return ingestKeys{
		signer: s,
		ver:    s.Verifier(),
		ed:     readKey(t, dir, evidence.Ed25519PubFile),
		ml:     readKey(t, dir, evidence.MLDSA65PubFile),
		vkey:   strings.TrimSpace(readKey(t, dir, evidence.CheckpointVKey)),
	}
}

func ingestInput(keys ingestKeys, project string, pkg []byte, now time.Time) IngestScan {
	return IngestScan{
		ProjectID:             project,
		Uploader:              "ada",
		Package:               pkg,
		Ed25519PEM:            keys.ed,
		MLDSA65PEM:            keys.ml,
		CheckpointVerifierKey: keys.vkey,
		Now:                   now,
	}
}

type findingSpec struct {
	component    cbom.Component
	ruleID       string
	deadline     string
	policyDigest string
	cbom         []byte
	eval         []byte
}

func oneFinding(t *testing.T, ref, ruleID, content, deadline string, stored bool) findingSpec {
	t.Helper()
	if content == "" {
		content = digestOf(ruleID)
	}
	comp := codeAsset(ref, content)
	if stored {
		fp := mustFingerprint(t, comp, ruleID, content)
		comp.Properties = append(comp.Properties, cbom.Property{Name: propFindingFingerprint, Value: ruleID + " " + fp})
	}
	return specFrom(t, comp, ruleID, deadline)
}

func specFrom(t *testing.T, comp cbom.Component, ruleID, deadline string) findingSpec {
	t.Helper()
	cbomBytes := marshalBOM(t, comp)
	policyDigest := digestOf("policy-" + ruleID)
	eval := marshalResult(t, policyDigest, evidence.DigestOf(cbomBytes), policy.Finding{
		RuleID: ruleID, Severity: "high", Deadline: deadline, Message: ruleID, AssetRef: comp.BOMRef,
		Source:    policy.Source{Document: "test", Version: "1", Section: "1"},
		Locations: []policy.Location{{Location: comp.BOMRef + ".js", Line: 1}},
	})
	return findingSpec{component: comp, ruleID: ruleID, deadline: deadline, policyDigest: policyDigest, cbom: cbomBytes, eval: eval}
}

func codeAsset(ref, ruleContent string) cbom.Component {
	line := 1
	return cbom.Component{
		Type:   cbom.TypeCryptoAsset,
		BOMRef: ref,
		Name:   ref,
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "jsts"},
			{Name: propRuleContent, Value: ruleContent},
			{Name: cbom.PropResolution, Value: "resolved"},
		},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
			Location:          ref + ".js",
			Line:              &line,
			AdditionalContext: "call pqtrail:snippet=" + snippetDigest,
		}}},
	}
}

func withoutResolution(c cbom.Component) cbom.Component {
	out := make([]cbom.Property, 0, len(c.Properties))
	for _, p := range c.Properties {
		if p.Name != cbom.PropResolution {
			out = append(out, p)
		}
	}
	c.Properties = out
	return c
}

func withResolution(c cbom.Component, value string) cbom.Component {
	c.SetProp(cbom.PropResolution, value)
	return c
}

func mustFingerprint(t *testing.T, c cbom.Component, ruleID, content string) string {
	t.Helper()
	locs, err := fingerprint.FromComponent(c)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := fingerprint.Fingerprint(c.BOMRef, ruleID, content, locs)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

func marshalBOM(t *testing.T, c cbom.Component) []byte {
	t.Helper()
	raw, err := json.Marshal(cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Components: []cbom.Component{c}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cbom.Parse(raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func marshalResult(t *testing.T, policyDigest, cbomDigest string, f policy.Finding) []byte {
	t.Helper()
	raw, err := json.Marshal(&policy.Result{
		Engine: "opa", EngineVersion: "1.23.2", Policy: "tr-02102-1", PolicyVersion: "2026-01",
		PolicyDigest: policyDigest, EvaluationDate: "2026-12-18", CBOMDigest: cbomDigest,
		Findings: []policy.Finding{f},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustPackage(t *testing.T, keys ingestKeys, spec findingSpec) []byte {
	t.Helper()
	ctx := context.Background()
	logDir := t.TempDir()
	lg, err := evidence.OpenLog(ctx, logDir, keys.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := lg.Close(cctx); err != nil {
			t.Errorf("close log: %v", err)
		}
	}()
	report := []byte("report " + spec.ruleID + "\n")
	cbomD := evidence.DigestOf(spec.cbom)
	evalD := evidence.DigestOf(spec.eval)
	repD := evidence.DigestOf(report)
	envs := map[string]*evidence.Envelope{}
	st, err := evidence.NewCBOMStatement(cbomD, evidence.CBOMPredicate{
		Format: "CycloneDX", SpecVersion: "1.7",
		Scanner: evidence.Tool{Name: "pqtrail-scanner-jsts", Version: "0.1.0"},
	})
	envs[evidence.EntryCBOM] = mustEnv(t, keys.signer, st, err)
	st, err = evidence.NewEvaluationStatement(evalD, cbomD, evidence.EvaluationPredicate{
		Engine: "opa", EngineVersion: "1.23.2", EvaluationDate: "2026-12-18",
		Evaluations: []evidence.PolicyEvaluation{{
			Policy: "tr-02102-1", PolicyVersion: "2026-01", PolicyDigest: spec.policyDigest, ResultDigest: evalD,
		}},
	})
	envs[evidence.EntryEvaluation] = mustEnv(t, keys.signer, st, err)
	st, err = evidence.NewReportStatement(repD, evalD, evidence.ReportPredicate{
		Generator: evidence.Tool{Name: "pqtrail", Version: "0.1.0"}, Format: "markdown",
	})
	envs[evidence.EntryReport] = mustEnv(t, keys.signer, st, err)
	var inputs []evidence.BundleInput
	for _, name := range []string{evidence.EntryCBOM, evidence.EntryEvaluation, evidence.EntryReport} {
		idx, err := lg.AppendEnvelope(ctx, envs[name])
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, evidence.BundleInput{Name: name, Envelope: envs[name], LogIndex: idx})
	}
	bundle, err := evidence.BuildBundle(ctx, lg, inputs, map[string][]byte{
		evidence.EntryCBOM: spec.cbom, evidence.EntryEvaluation: spec.eval, evidence.EntryReport: report,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(ctx); err != nil {
		t.Fatal(err)
	}
	seen := map[string][]byte{}
	if _, err := verify.Verify(ctx, bundle, logFetcher{root: logDir, seen: seen}, keys.ver); err != nil {
		t.Fatal(err)
	}
	var cp []byte
	var tiles []verify.Tile
	for p, b := range seen {
		if p == layout.CheckpointPath {
			cp = b
			continue
		}
		tiles = append(tiles, verify.Tile{Path: p, Bytes: b})
	}
	if len(cp) == 0 || len(tiles) == 0 {
		t.Fatalf("checkpoint %d tiles %d", len(cp), len(tiles))
	}
	pkg, err := verify.BuildPackage(bundle, cp, tiles, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func mustEnv(t *testing.T, s *evidence.Signer, st *evidence.Statement, err error) *evidence.Envelope {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	env, err := evidence.Sign(s, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

type logFetcher struct {
	root string
	seen map[string][]byte
}

func (f logFetcher) Read(_ context.Context, p string) ([]byte, error) {
	if p == "" || strings.Contains(p, "..") || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(p))) // #nosec G304 -- test log tile under t.TempDir
	if err != nil {
		if os.IsNotExist(err) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	if f.seen != nil {
		f.seen[p] = bytes.Clone(b)
	}
	return b, nil
}

func readKey(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- test key dir from t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func assertScanPair(t *testing.T, ctx context.Context, conn *pgx.Conn, findingID, scanID string) {
	t.Helper()
	var first, last string
	if err := conn.QueryRow(ctx, `SELECT first_scan_id, last_scan_id FROM findings WHERE id = $1`, findingID).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if first != scanID || last != scanID {
		t.Fatalf("finding %s first %s last %s scan %s", findingID, first, last, scanID)
	}
}

func assertDeadline(t *testing.T, ctx context.Context, conn *pgx.Conn, findingID, date string) {
	t.Helper()
	var dl *time.Time
	if err := conn.QueryRow(ctx, `SELECT deadline FROM finding_observations WHERE finding_id = $1`, findingID).Scan(&dl); err != nil {
		t.Fatal(err)
	}
	if date == "" {
		if dl != nil {
			t.Fatalf("deadline %s", dl)
		}
		return
	}
	if dl == nil || dl.UTC().Format(time.DateOnly) != date {
		t.Fatalf("deadline %v", dl)
	}
}

func assertPolicyDigest(t *testing.T, ctx context.Context, conn *pgx.Conn, findingID, digest string) {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err := conn.QueryRow(ctx, `SELECT policy_digest FROM finding_observations WHERE finding_id = $1`, findingID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("policy digest %x", got)
	}
}

func sameIDs(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	g := append([]string{}, got...)
	w := append([]string{}, want...)
	sort.Strings(g)
	sort.Strings(w)
	return reflect.DeepEqual(g, w)
}
