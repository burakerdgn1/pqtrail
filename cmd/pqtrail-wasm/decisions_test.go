package main

import (
	"bytes"
	"cmp"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/approval"
	"pqtrail/internal/cbom"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/jcs"
	"pqtrail/internal/policy"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

func TestDecisionSignatureFailures(t *testing.T) {
	w := newScenario(t)
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	outsider := newTestApprover(t, "erin", "critical")

	t.Run("signer not in roster", func(t *testing.T) {
		req := w.request(t, w.ada)
		foreign := w.approve(t, outsider, req)
		pkg := w.pack(t, []*evidence.Envelope{req, foreign}, nil, "")
		assertSameCode(t, native, wasm, pkg.request, approval.ErrBadSignature.Error(), false)
		cliStderr(t, cli, pkg, approval.ErrBadSignature.Error())
	})

	t.Run("missing mldsa signature", func(t *testing.T) {
		req := w.request(t, w.ada)
		appr := w.approve(t, w.bela, req)
		pkg := w.pack(t, []*evidence.Envelope{req, dropMLDSA(t, appr)}, nil, "")
		assertSameCode(t, native, wasm, pkg.request, approval.ErrBadSignature.Error(), false)
		cliStderr(t, cli, pkg, approval.ErrBadSignature.Error())
	})
}

func TestApproverLevelInsufficient(t *testing.T) {
	w := newScenario(t)
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	fp := w.useCriticalMD5(t)
	// The request claims low. The signed evaluation says critical.
	req := w.requestFor(t, w.ada, fp, "low")
	low := w.approve(t, w.cara, req)
	cos, vkey, stop := startWitness(t, w.verifier)
	defer stop()
	pkg := w.pack(t, []*evidence.Envelope{req, low}, cos, vkey)
	nativeOut, wasmOut := assertSameCode(t, native, wasm, pkg.request, string(approval.StatusInsufficient), true)
	got := decodeOut(t, nativeOut)
	if got.Time == "" || len(got.DecisionResults) != 1 || got.DecisionResults[0].Valid || got.DecisionResults[0].Reason != string(approval.StatusInsufficient) {
		t.Fatalf("insufficient result: %+v\n%s", got, nativeOut)
	}
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatal("native and wasm differ")
	}
	cliNoAcceptance(t, cli, pkg, vkey)
}

func TestPolicyContentMismatchSameCode(t *testing.T) {
	w := newScenario(t)
	original := w.policyRoot
	mutated := copyPolicyTree(t, original)
	readme := filepath.Join(mutated, "tr-02102-1", "README.md")
	body, err := os.ReadFile(readme) // #nosec G304 -- readme is inside the temp policy copy.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readme, append(body, []byte("\n# mismatch\n")...), 0o600); err != nil { // #nosec G306 -- temp policy copy.
		t.Fatal(err)
	}
	w.policyRoot = mutated
	w.cbomArt, w.evalArt, w.evalPred = w.evaluate()
	w.cbomEnv, w.evalEnv = w.signScan()
	req := w.request(t, w.ada)
	pkg := w.pack(t, []*evidence.Envelope{req}, nil, "")
	pkg.policy = original
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	nativeOut, _ := assertSameCode(t, native, wasm, pkg.request, fingerprint.ErrPolicyContent.Error(), false)
	if bytes.Contains(nativeOut, []byte(`"valid":true`)) || bytes.Contains(nativeOut, []byte("accepted")) {
		t.Fatalf("mismatch produced a decision\n%s", nativeOut)
	}
	cliStderr(t, cli, pkg, fingerprint.ErrPolicyContent.Error())
}

// Both verifiers take the pack version that the evaluation records, not the one
// published first.
func TestDecisionOnALaterPackVersion(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	w := newScenario(t)
	w.issued, w.expires, w.evidenceAt = "2026-06-01", "2026-06-20", "2026-06-10T08:00:00Z"
	w.packRef = "tr-02102-1@2026-01.1"
	req := w.requestFor(t, w.cara, w.useCriticalMD5(t), "critical")
	pkg, vkeys := decisionPackage(t, w, req, w.approve(t, w.ada, req), w.approve(t, w.bela, req))
	raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, raw, true, "")
	if note := decodeOut(t, raw).DecisionResults[0].Note; note != "" {
		t.Errorf("note %q: the finding was not found", note)
	}
	if code, out, errs := cliVerify(t, cli, pkg, vkeys); code != 0 || !strings.Contains(out, "check decision-validity passed") {
		t.Errorf("CLI exit %d\n%s\n%s", code, errs, out)
	}
}

func TestMissingPackVersionHasTheContentCode(t *testing.T) {
	_, err := findingRefs(&verify.Verified{Artifacts: map[string][]byte{
		verify.EntryCBOM:       readFile(t, filepath.Join(moduleRoot(t), "cmd/pqtrail/testdata/fake.cbom.json")),
		verify.EntryEvaluation: []byte(`{"results":[{"policy":"tr-02102-1","policyVersion":"2099-01","policyDigest":"sha256:00","findings":[]}]}`),
	}})
	if got := failureCode(err); got != fingerprint.ErrPolicyContent.Error() {
		t.Errorf("code %q for %v", got, err)
	}
}

func TestUnknownFingerprintStaysUnmatched(t *testing.T) {
	w := newScenario(t)
	native, wasm := verifierBins(t)
	req := w.request(t, w.ada)
	low := w.approve(t, w.cara, req)
	cos, vkey, stop := startWitness(t, w.verifier)
	defer stop()
	pkg := w.pack(t, []*evidence.Envelope{req, low}, cos, vkey)
	nativeOut, wasmOut := assertSameCode(t, native, wasm, pkg.request, "", true)
	got := decodeOut(t, nativeOut)
	if len(got.DecisionResults) != 1 || !got.DecisionResults[0].Valid || got.DecisionResults[0].Reason != "" ||
		got.DecisionResults[0].Note != approval.StatusUnmatched.Note() {
		t.Fatalf("unmatched result: %+v\n%s", got, nativeOut)
	}
	if c := checkByName(t, got, verify.CheckDecisionValidity); c.Result != verify.CheckPassed {
		t.Fatalf("check %+v, want passed", c)
	}
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatal("native and wasm differ")
	}
	_ = vkey
}

type scenario struct {
	t          *testing.T
	root       string
	signer     *evidence.Signer
	verifier   *evidence.Verifier
	keyDir     string
	ada, bela  testApprover
	cara, dora testApprover
	issued     string
	expires    string
	evidenceAt string
	trustRaw   []byte
	trustRoot  string
	cbomArt    []byte
	evalArt    []byte
	reportArt  []byte
	cbomEnv    *evidence.Envelope
	evalEnv    *evidence.Envelope
	evalPred   evidence.EvaluationPredicate
	policyRoot string
	// unpackaged is appended to the log after the decisions and before the
	// scan, and stays out of the bundle.
	unpackaged []*evidence.Envelope
	// afterFirst is logged right after the first decision, also left out.
	afterFirst []*evidence.Envelope
	// packRef is the pack useCriticalMD5 evaluates, tr-02102-1@2026-01 if empty.
	packRef string
	// consumedStamp cosigns the log right after a consumption; the result is
	// its entry checkpoint.
	consumedStamp func(*testing.T, *evidence.Log) []byte
}

type testApprover struct {
	id   string
	sev  string
	sign *trust.Signer
}

func (a testApprover) identity() approval.Identity {
	return approval.Identity{ID: a.id, Issuer: "https://idp.example/" + a.id, Subject: a.id}
}

type packed struct {
	request []byte
	bundle  string
	logDir  string
	keyDir  string
	root    string
	policy  string
}

func newScenario(t *testing.T) *scenario {
	t.Helper()
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := evidence.GenerateKeys(keyDir); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	w := &scenario{
		t: t, root: root, signer: signer, verifier: signer.Verifier(), keyDir: keyDir,
		ada: newTestApprover(t, "ada", "critical"), bela: newTestApprover(t, "bela", "critical"),
		cara: newTestApprover(t, "cara", "low"), dora: newTestApprover(t, "dora", "low"), policyRoot: filepath.Join(moduleRoot(t), "policy"),
		reportArt: []byte("# report\n"),
	}
	w.trustRaw, w.trustRoot = w.signTrust()
	w.cbomArt, w.evalArt, w.evalPred = w.evaluate()
	w.cbomEnv, w.evalEnv = w.signScan()
	return w
}

func newTestApprover(t *testing.T, id, sev string) testApprover {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return testApprover{id: id, sev: sev, sign: s}
}

func (w *scenario) signTrust() ([]byte, string) {
	w.t.Helper()
	doc := trust.Document{
		Log:         trust.Log{Origin: w.verifier.Origin(), VKeys: []string{w.verifier.CheckpointVerifierKey()}},
		TimeSources: []trust.TimeSource{},
		Approvers: []trust.Approver{
			w.ada.sign.Approver(w.ada.id, w.ada.identity().Issuer, w.ada.id, w.ada.sev),
			w.bela.sign.Approver(w.bela.id, w.bela.identity().Issuer, w.bela.id, w.bela.sev),
			w.cara.sign.Approver(w.cara.id, w.cara.identity().Issuer, w.cara.id, w.cara.sev),
			w.dora.sign.Approver(w.dora.id, w.dora.identity().Issuer, w.dora.id, w.dora.sev),
		},
		Policy: trust.Policy{CriticalApprovers: 2, MaxDays: 30},
	}
	payload, err := trust.Init(doc)
	if err != nil {
		w.t.Fatal(err)
	}
	raw := payload
	for _, a := range []testApprover{w.ada, w.bela, w.cara, w.dora} {
		raw, err = trust.Sign(raw, a.sign)
		if err != nil {
			w.t.Fatal(err)
		}
	}
	sum := trust.Digest(payload)
	if err := trust.VerifyChain([][]byte{raw}, sum); err != nil {
		w.t.Fatal(err)
	}
	return raw, sum
}

func (w *scenario) evaluate() ([]byte, []byte, evidence.EvaluationPredicate) {
	w.t.Helper()
	bom, err := jcs.Canonicalize([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7"}`))
	if err != nil {
		w.t.Fatal(err)
	}
	refs, err := evalset.ParseRefs([]string{"tr-02102-1@2026-01"})
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := evalset.Run(context.Background(), w.policyRoot, refs, evalset.Input{
		BOM: bom, BOMDigest: evidence.DigestOf(bom), Date: "2026-06-10",
	})
	if err != nil {
		w.t.Fatal(err)
	}
	pred := evidence.EvaluationPredicate{
		Engine: out.Set.Results[0].Engine, EngineVersion: out.Set.Results[0].EngineVersion,
		EvaluationDate: out.Set.Results[0].EvaluationDate, ContextDigest: out.Set.ContextDigest,
	}
	for _, r := range out.Set.Results {
		d, err := policy.ResultDigest(r)
		if err != nil {
			w.t.Fatal(err)
		}
		var counts map[string]int
		for _, f := range r.Findings {
			if counts == nil {
				counts = map[string]int{}
			}
			counts[f.Severity]++
		}
		pred.Evaluations = append(pred.Evaluations, evidence.PolicyEvaluation{
			Policy: r.Policy, PolicyVersion: r.PolicyVersion, PolicyDigest: r.PolicyDigest,
			ResultDigest: d, FindingCounts: counts,
		})
	}
	return bom, out.JSON, pred
}

func (w *scenario) signScan() (*evidence.Envelope, *evidence.Envelope) {
	w.t.Helper()
	cbomD := evidence.DigestOf(w.cbomArt)
	st, err := evidence.NewCBOMStatement(cbomD, evidence.CBOMPredicate{
		Format: "CycloneDX", SpecVersion: "1.7", Scanner: evidence.Tool{Name: "pqtrail-wasm-test", Version: "0.1.0"},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	cbom, err := evidence.Sign(w.signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	st, err = evidence.NewEvaluationStatement(evidence.DigestOf(w.evalArt), cbomD, w.evalPred)
	if err != nil {
		w.t.Fatal(err)
	}
	eval, err := evidence.Sign(w.signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return cbom, eval
}

func (w *scenario) request(t *testing.T, requester testApprover) *evidence.Envelope {
	t.Helper()
	return w.requestFor(t, requester, evidence.DigestOf([]byte("wasm-finding")), "high")
}

func (w *scenario) requestFor(t *testing.T, requester testApprover, fp, sev string) *evidence.Envelope {
	t.Helper()
	issued, expires := w.issued, w.expires
	if issued == "" {
		issued = "2026-06-01"
	}
	if expires == "" {
		expires = "2026-06-20"
	}
	st, err := approval.NewRequest(approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp,
		Severity: sev, Issued: issued, Expires: expires, Reason: "wasm demo",
		TrustDigest: w.trustRoot, Requester: requester.identity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(requester.sign, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// useCriticalMD5 replaces the empty scan with a CBOM whose signed evaluation
// contains TR02102-1-MD5 at critical, and returns that finding's fingerprint.
func (w *scenario) useCriticalMD5(t *testing.T) string {
	t.Helper()
	raw := readFile(t, filepath.Join(moduleRoot(t), "cmd/pqtrail/testdata/fake.cbom.json"))
	const old = `"location": "src/a.ts", "line": 5, "offset": 1`
	const snippet = "node:crypto.createHash pqtrail:snippet=sha256:" +
		"d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"
	neu := old + `, "additionalContext": "` + snippet + `"`
	text := strings.Replace(string(raw), old, neu, 1)
	const prop = `{ "name": "pqtrail:resolution", "value": "resolved" }`
	anchor := neu + ` } ] },
      "properties": [ ` + prop + ` ]`
	if !strings.Contains(text, anchor) {
		t.Fatal("fake CBOM no longer has the MD5 occurrence shape")
	}
	text = strings.Replace(text, anchor, neu+` } ] },
      "properties": [ `+prop+`, { "name": "pqtrail:source", "value": "jsts" } ]`, 1)
	bom, err := jcs.Canonicalize([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	refs, err := evalset.ParseRefs([]string{cmp.Or(w.packRef, "tr-02102-1@2026-01")})
	if err != nil {
		t.Fatal(err)
	}
	out, err := evalset.Run(context.Background(), w.policyRoot, refs, evalset.Input{
		BOM: bom, BOMDigest: evidence.DigestOf(bom), Date: "2026-06-10",
	})
	if err != nil {
		t.Fatal(err)
	}
	w.cbomArt, w.evalArt = bom, out.JSON
	w.evalPred = evidence.EvaluationPredicate{
		Engine: out.Set.Results[0].Engine, EngineVersion: out.Set.Results[0].EngineVersion,
		EvaluationDate: out.Set.Results[0].EvaluationDate, ContextDigest: out.Set.ContextDigest,
	}
	for _, r := range out.Set.Results {
		d, err := policy.ResultDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		var counts map[string]int
		for _, f := range r.Findings {
			if counts == nil {
				counts = map[string]int{}
			}
			counts[f.Severity]++
		}
		w.evalPred.Evaluations = append(w.evalPred.Evaluations, evidence.PolicyEvaluation{
			Policy: r.Policy, PolicyVersion: r.PolicyVersion, PolicyDigest: r.PolicyDigest,
			ResultDigest: d, FindingCounts: counts,
		})
	}
	w.cbomEnv, w.evalEnv = w.signScan()
	fp := md5Fingerprint(t, bom, out.Set.Results, w.policyRoot)
	return fp
}

func md5Fingerprint(t *testing.T, bomRaw []byte, results []*policy.Result, policyRoot string) string {
	t.Helper()
	bom, err := cbom.Parse(bomRaw)
	if err != nil {
		t.Fatal(err)
	}
	var findings []fingerprint.EvalFinding
	var want fingerprint.EvalFinding
	for _, r := range results {
		for _, f := range r.Findings {
			item := fingerprint.EvalFinding{
				Policy: r.Policy, RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, AssetRef: f.AssetRef,
			}
			findings = append(findings, item)
			if f.RuleID == "TR02102-1-MD5" {
				if f.Severity != "critical" {
					t.Fatalf("MD5 severity %s", f.Severity)
				}
				if want.RuleID != "" {
					t.Fatal("two MD5 findings")
				}
				want = item
			}
		}
	}
	if want.RuleID == "" {
		t.Fatal("TR02102-1-MD5 was not produced")
	}
	keys, err := fingerprint.Keys(bom, findings, func(name string) (map[string][]byte, error) {
		return policyDir(policyRoot, name)
	})
	if err != nil {
		t.Fatal(err)
	}
	var fp string
	for i, f := range findings {
		if f.RuleID != "TR02102-1-MD5" {
			continue
		}
		if keys[i].Fingerprint == "" {
			t.Fatalf("MD5 is unhashable: %s", keys[i].Unhashed)
		}
		fp = keys[i].Fingerprint
	}
	if fp == "" {
		t.Fatal("MD5 fingerprint missing")
	}
	return fp
}

func policyDir(root, name string) (map[string][]byte, error) {
	entries, err := os.ReadDir(filepath.Join(root, name))
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, name, e.Name())) // #nosec G304 -- name is a policy pack under the repo policy root.
		if err != nil {
			return nil, err
		}
		files[name+"/"+e.Name()] = b
	}
	return files, nil
}

func (w *scenario) approve(t *testing.T, approver testApprover, req *evidence.Envelope) *evidence.Envelope {
	t.Helper()
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(req.Payload), TrustDigest: w.trustRoot, Approver: approver.identity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(approver.sign, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func dropMLDSA(t *testing.T, env *evidence.Envelope) *evidence.Envelope {
	t.Helper()
	out := *env
	out.Signatures = nil
	for _, s := range env.Signatures {
		if strings.HasPrefix(s.KeyID, "ed25519:") {
			cp := s
			cp.Sig = bytes.Clone(s.Sig)
			out.Signatures = append(out.Signatures, cp)
		}
	}
	if len(out.Signatures) != 1 || len(env.Signatures) != 2 {
		t.Fatalf("signatures kept %d of %d", len(out.Signatures), len(env.Signatures))
	}
	return &out
}

func (w *scenario) pack(t *testing.T, decisions []*evidence.Envelope, cos evidence.Cosigner, witness string) packed {
	t.Helper()
	if cos == nil {
		return w.packCosigned(t, decisions, nil, nil)
	}
	return w.packCosigned(t, decisions, []evidence.Cosigner{cos}, []string{witness})
}

// packCosigned builds the package with one cosignature line per cosigner, in
// order. witnesses are the vkeys the request trusts.
func (w *scenario) packCosigned(t *testing.T, decisions []*evidence.Envelope, cosigners []evidence.Cosigner, witnesses []string) packed {
	t.Helper()
	ctx := context.Background()
	logDir := filepath.Join(t.TempDir(), "log")
	log, err := evidence.OpenLog(ctx, logDir, w.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close(context.Background()) }()
	var decIn []evidence.DecisionInput
	var decRaw [][]byte
	var leaves [][]byte
	for _, env := range decisions {
		idx, err := log.AppendEnvelope(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		in := evidence.DecisionInput{Envelope: env, LogIndex: idx}
		if st, err := evidence.ParseStatement(env.Payload); w.consumedStamp != nil && err == nil && st.PredicateType == evidence.PredicateConsumption {
			in.Checkpoint = w.consumedStamp(t, log)
		}
		decIn = append(decIn, in)
		decRaw = append(decRaw, raw)
		leaves = append(leaves, verify.LeafHash(raw))
		if len(leaves) == 1 {
			for _, env := range w.afterFirst {
				if _, err := log.AppendEnvelope(ctx, env); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, env := range w.unpackaged {
		if _, err := log.AppendEnvelope(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := evidence.DecisionsDigest(leaves)
	if err != nil {
		t.Fatal(err)
	}
	evidenceAt := w.evidenceAt
	if evidenceAt == "" {
		evidenceAt = "2026-06-10T08:00:00Z"
	}
	st, err := evidence.NewReportStatement(evidence.DigestOf(w.reportArt), evidence.DigestOf(w.evalArt), evidence.ReportPredicate{
		Generator: evidence.Tool{Name: "pqtrail", Version: "0.1.0"}, Format: "markdown",
		DecisionsDigest: digest, EvidenceTime: evidenceAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	var inputs []evidence.BundleInput
	for _, item := range []struct {
		name string
		env  *evidence.Envelope
	}{
		{evidence.EntryCBOM, w.cbomEnv},
		{evidence.EntryEvaluation, w.evalEnv},
		{evidence.EntryReport, rep},
	} {
		idx, err := log.AppendEnvelope(ctx, item.env)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, evidence.BundleInput{Name: item.name, Envelope: item.env, LogIndex: idx})
	}
	bundle, err := evidence.BuildDecisionBundle(ctx, log, inputs, map[string][]byte{
		evidence.EntryCBOM: w.cbomArt, evidence.EntryEvaluation: w.evalArt, evidence.EntryReport: w.reportArt,
	}, decIn, [][]byte{w.trustRaw}, cosigners...)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(ctx); err != nil {
		t.Fatal(err)
	}
	recVerifier := w.verifier
	for _, vkey := range witnesses {
		recVerifier, err = recVerifier.WithWitness(vkey)
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]struct{}{}
	if _, err := verify.Verify(ctx, bundle, dirReader{root: logDir, seen: seen}, recVerifier); err != nil {
		t.Fatal(err)
	}
	cp, err := os.ReadFile(filepath.Join(logDir, filepath.FromSlash(layout.CheckpointPath))) // #nosec G304 -- logDir is a temp directory this test created.
	if err != nil {
		t.Fatal(err)
	}
	var tiles []verify.Tile
	for path := range seen {
		b, err := os.ReadFile(filepath.Join(logDir, filepath.FromSlash(path))) // #nosec G304 -- logDir is a temp directory this test created.
		if err != nil {
			t.Fatal(err)
		}
		tiles = append(tiles, verify.Tile{Path: path, Bytes: b})
	}
	pkg, err := verify.BuildPackage(bundle, cp, tiles, [][]byte{w.trustRaw}, decRaw)
	if err != nil {
		t.Fatal(err)
	}
	ed := readFile(t, filepath.Join(w.keyDir, evidence.Ed25519PubFile))
	ml := readFile(t, filepath.Join(w.keyDir, evidence.MLDSA65PubFile))
	vkey := readFile(t, filepath.Join(w.keyDir, evidence.CheckpointVKey))
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(bundlePath, bundle, 0o644); err != nil { // #nosec G306 -- public test bundle.
		t.Fatal(err)
	}
	return packed{
		request: demoRequest(t, string(pkg), demoKeySet{ed: string(ed), ml: string(ml), vkey: strings.TrimSpace(string(vkey))}, w.trustRoot, witnesses),
		bundle:  bundlePath, logDir: logDir, keyDir: w.keyDir, root: w.trustRoot, policy: w.policyRoot,
	}
}

type dirReader struct {
	root string
	seen map[string]struct{}
}

func (r dirReader) Read(_ context.Context, path string) ([]byte, error) {
	if path == "" || strings.Contains(path, "..") || strings.HasPrefix(path, "/") || strings.ContainsAny(path, `\:`) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(path))) // #nosec G304 -- root is a temp directory this test created.
	if err != nil {
		return nil, err
	}
	if path != layout.CheckpointPath && r.seen != nil {
		r.seen[path] = struct{}{}
	}
	return b, nil
}

func copyPolicyTree(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "policy")
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		if !d.Type().IsRegular() {
			return os.ErrInvalid
		}
		b, err := os.ReadFile(path) // #nosec G304 -- path is a file under the repo policy tree.
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600) // #nosec G306 -- temp policy copy.
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// The report says 1 March, the only cosignature is on 2 March, and the
// acceptance ended on 1 March: the witness day decides, not the report's own
// time (İ1-01). The name is kept from the rule this replaced.
func TestDecisionDayFollowsReportEvidenceTime(t *testing.T) {
	w := newScenario(t)
	w.issued = "2026-03-01"
	w.expires = "2026-03-01"
	w.evidenceAt = "2026-03-01T23:50:00Z"
	native, wasm := verifierBins(t)
	fp := w.useCriticalMD5(t)
	req := w.requestFor(t, w.cara, fp, "critical")
	ada := w.approve(t, w.ada, req)
	bela := w.approve(t, w.bela, req)
	cos, vkey, stop := startWitnessAt(t, w.verifier, time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC))
	defer stop()
	pkg := w.pack(t, []*evidence.Envelope{req, ada, bela}, cos, vkey)
	nativeOut, wasmOut := assertSameCode(t, native, wasm, pkg.request, "", true)
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatal("native and wasm differ")
	}
	got := decodeOut(t, nativeOut)
	if got.Time != "2026-03-02T00:10:00Z" {
		t.Fatalf("checkpoint time %q, want 2026-03-02T00:10:00Z\n%s", got.Time, nativeOut)
	}
	if got.Statements < 3 || got.Decisions != len(got.DecisionResults) || len(got.DecisionResults) != 1 {
		t.Fatalf("counts: %+v\n%s", got, nativeOut)
	}
	d := got.DecisionResults[0]
	if d.Valid || d.Reason != string(approval.StatusExpired) || d.ID == "" || d.Kind != approval.KindRiskAcceptance || d.Fingerprint == "" {
		t.Fatalf("decision %+v, want expired on the witness day", d)
	}
	assertDecisionIdentity(t, nativeOut)
}

func startWitness(t *testing.T, v *evidence.Verifier) (evidence.Cosigner, string, func()) {
	t.Helper()
	return startWitnessAt(t, v, time.Date(2026, 6, 10, 8, 0, 0, 0, time.UTC))
}

func startWitnessAt(t *testing.T, v *evidence.Verifier, now time.Time) (evidence.Cosigner, string, func()) {
	t.Helper()
	dir := t.TempDir()
	if err := witness.GenerateKeys(dir, "witness.example/w1"); err != nil {
		t.Fatal(err)
	}
	vkey := strings.TrimSpace(string(readFile(t, filepath.Join(dir, witness.VKeyFile))))
	key, err := witness.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{v}, StatePath: filepath.Join(dir, "state.json"), Init: true,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	client, err := witness.NewClient(httpSrv.URL, vkey)
	if err != nil {
		httpSrv.Close()
		_ = srv.Close()
		t.Fatal(err)
	}
	return client, vkey, func() {
		httpSrv.Close()
		_ = srv.Close()
	}
}

func assertSameCode(t *testing.T, native, wasm string, in []byte, code string, ok bool) (nativeOut, wasmOut []byte) {
	t.Helper()
	nativeOut = runJSON(t, native, in)
	wasmOut = runJSON(t, wasm, in)
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatalf("native and wasm differ\nnative %s\nwasm %s", nativeOut, wasmOut)
	}
	got := decodeOut(t, nativeOut)
	if got.OK != ok || got.Code != code {
		t.Fatalf("ok %v code %q, want ok %v code %q\n%s", got.OK, got.Code, ok, code, nativeOut)
	}
	return nativeOut, wasmOut
}

func buildPQTrail(t *testing.T) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "pqtrail")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/pqtrail")
	cmd.Dir = moduleRoot(t)
	cmd.Env = toolEnv(nil)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build pqtrail: %v\n%s", err, b)
	}
	return out
}

func cliNoAcceptance(t *testing.T, bin string, pkg packed, witness string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "witness.vkey")
	if err := os.WriteFile(path, []byte(witness+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "verify", pkg.bundle, "--log", pkg.logDir, "--keys", pkg.keyDir, "--trust-root", pkg.root, "--policy-root", pkg.policy, "--witness", path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !strings.Contains(stderr.String(), "decision-validity (insufficient)") {
		t.Fatalf("pqtrail verify: %v, want exit 1 for an insufficient approval\nstderr: %s\nstdout: %s", err, stderr.String(), stdout.String())
	}
	if strings.Contains(stdout.String(), "kabul edildi") || strings.Contains(stderr.String(), "kabul edildi") {
		t.Fatalf("lowered severity was accepted\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
	}
}

func cliStderr(t *testing.T, bin string, pkg packed, sentinel string) {
	t.Helper()
	cmd := exec.Command(bin, "verify", pkg.bundle, "--log", pkg.logDir, "--keys", pkg.keyDir, "--trust-root", pkg.root, "--policy-root", pkg.policy)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatalf("pqtrail verify succeeded\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), sentinel) {
		t.Fatalf("stderr missing %q\nstderr: %s\nstdout: %s", sentinel, stderr.String(), stdout.String())
	}
}
