// Command gensample writes the public demo package under demo/wasm-verify.
// Private keys stay in a temporary directory and are not written here.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	policydata "pqtrail/policy"
)

const (
	issued  = "2026-06-01"
	expires = "2026-06-20"
	// scanTime is the evidence time of the witnessed report and the witness clock.
	scanTime = "2026-06-10T08:00:00Z"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	root, err := os.MkdirTemp("", "pqtrail-wasm-demo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(root) }()

	keyDir := filepath.Join(root, "keys")
	if err := evidence.GenerateKeys(keyDir); err != nil {
		return err
	}
	signer, err := evidence.LoadSigner(keyDir)
	if err != nil {
		return err
	}
	verifier := signer.Verifier()
	cosigner, witnessVKey, stop, err := startWitness(root, verifier)
	if err != nil {
		return err
	}
	defer stop()
	ada, err := newApprover(root, "ada", "critical")
	if err != nil {
		return err
	}
	bela, err := newApprover(root, "bela", "critical")
	if err != nil {
		return err
	}
	cara, err := newApprover(root, "cara", "low")
	if err != nil {
		return err
	}
	trustRaw, payload, err := signTrust(verifier, witnessVKey, ada, bela, cara)
	if err != nil {
		return err
	}
	rootDigest := trust.Digest(payload)
	reqEnv, apprEnv, err := signDecisions(ada, bela, rootDigest)
	if err != nil {
		return err
	}
	badReq, err := mutateExpires(reqEnv)
	if err != nil {
		return err
	}

	// The witnessed package carries a real evaluation, so its decision is about
	// a finding that exists and is accepted at the witness time.
	valid, err := witnessedPackage(ctx, filepath.Join(root, "valid-log"), signer, verifier, trustRaw, rootDigest, cosigner, witnessVKey, ada, bela, cara)
	if err != nil {
		return err
	}
	witnessedCorrupt, err := mutateArtifact(valid)
	if err != nil {
		return err
	}

	// The other samples have no witness line and no evidence time: they show
	// one broken check each, and what a package without a trusted time gets.
	cbomArt := []byte(`{"demo":"wasm","kind":"cbom"}`)
	evalArt := []byte(`{"demo":"wasm","kind":"result"}`)
	reportArt := []byte(`{"demo":"wasm","kind":"report"}`)
	cbomEnv, evalEnv, err := signScan(signer, cbomArt, evalArt)
	if err != nil {
		return err
	}

	plain := scanFiles{cbom: cbomArt, eval: evalArt, report: reportArt, cbomEnv: cbomEnv, evalEnv: evalEnv}
	unwitnessed, err := assemble(ctx, filepath.Join(root, "unwitnessed-log"), signer, verifier, trustRaw, []*evidence.Envelope{reqEnv, apprEnv}, plain)
	if err != nil {
		return err
	}
	expired, err := assemble(ctx, filepath.Join(root, "expiry-log"), signer, verifier, trustRaw, []*evidence.Envelope{badReq, apprEnv}, plain)
	if err != nil {
		return err
	}
	artifact, err := mutateArtifact(unwitnessed)
	if err != nil {
		return err
	}
	signature, err := mutateSignature(unwitnessed)
	if err != nil {
		return err
	}
	inclusion, err := mutateInclusion(unwitnessed)
	if err != nil {
		return err
	}

	ed, err := os.ReadFile(filepath.Join(keyDir, evidence.Ed25519PubFile)) // #nosec G304 -- keyDir is the temp directory this process created.
	if err != nil {
		return err
	}
	ml, err := os.ReadFile(filepath.Join(keyDir, evidence.MLDSA65PubFile)) // #nosec G304 -- keyDir is the temp directory this process created.
	if err != nil {
		return err
	}
	vkey, err := os.ReadFile(filepath.Join(keyDir, evidence.CheckpointVKey)) // #nosec G304 -- keyDir is the temp directory this process created.
	if err != nil {
		return err
	}
	keys := pubKeys{ed: string(ed), ml: string(ml), vkey: string(vkey)}
	out := "demo/wasm-verify"
	files := map[string][]byte{
		"valid-package.json":       valid,
		"corrupt-package.json":     witnessedCorrupt,
		"unwitnessed-package.json": unwitnessed,
		"witness.vkey":             []byte(witnessVKey + "\n"),
		"corrupt-artifact.json":    artifact,
		"corrupt-expiry.json":      expired,
		"corrupt-signature.json":   signature,
		"corrupt-inclusion.json":   inclusion,
		"trust-root":               []byte(rootDigest + "\n"),
		"ed25519.pub":              ed,
		"mldsa65.pub":              ml,
		"checkpoint.vkey":          vkey,
	}
	for name, body := range files {
		if bytes.Contains(body, []byte("PRIVATE")) {
			return fmt.Errorf("%s contains private key material", name)
		}
		if err := os.WriteFile(filepath.Join(out, name), body, 0o644); err != nil { // #nosec G306 -- the demo publishes public samples.
			return err
		}
	}
	if err := mustParse(valid); err != nil {
		return fmt.Errorf("valid: %w", err)
	}
	good := verify.VerifyJSON(request(string(valid), keys, rootDigest, witnessVKey))
	if !bytes.Contains(good, []byte(`"ok":true`)) {
		return fmt.Errorf("valid sample rejected: %s", good)
	}
	bare := verify.VerifyJSON(request(string(unwitnessed), keys, rootDigest))
	if !bytes.Contains(bare, []byte(`"ok":true`)) {
		return fmt.Errorf("unwitnessed sample rejected: %s", bare)
	}
	broken := verify.VerifyJSON(request(string(witnessedCorrupt), keys, rootDigest, witnessVKey))
	if !bytes.Contains(broken, []byte(`"ok":false`)) || !bytes.Contains(broken, []byte(verify.ErrArtifactDigest.Error())) {
		return fmt.Errorf("corrupt witnessed sample: %s", broken)
	}
	for name, pkg := range map[string][]byte{
		"artifact":  artifact,
		"signature": signature,
		"inclusion": inclusion,
		"expiry":    expired,
	} {
		if err := mustParse(pkg); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := mustIntegrityCode(artifact, keys, rootDigest, verify.ErrArtifactDigest.Error()); err != nil {
		return fmt.Errorf("artifact: %w", err)
	}
	if err := mustIntegrityCode(signature, keys, rootDigest, verify.ErrBadSignature.Error()); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if err := mustIntegrityCode(inclusion, keys, rootDigest, verify.ErrInclusionProof.Error()); err != nil {
		return fmt.Errorf("inclusion: %w", err)
	}
	// The expiry byte is inside a logged envelope, so inclusion still holds.
	// The human signature no longer matches; cmd/pqtrail-wasm reports that.
	expiredIntegrity := verify.VerifyJSON(request(string(expired), keys, rootDigest))
	if !bytes.Contains(expiredIntegrity, []byte(`"ok":true`)) {
		return fmt.Errorf("expiry sample failed before the human signature: %s", expiredIntegrity)
	}
	return nil
}

type pubKeys struct{ ed, ml, vkey string }

type approver struct {
	id   string
	sev  string
	sign *trust.Signer
}

func newApprover(root, id, sev string) (approver, error) {
	dir := filepath.Join(root, "approver-"+id)
	if err := trust.GenerateApproverKeys(dir); err != nil {
		return approver{}, err
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		return approver{}, err
	}
	return approver{id: id, sev: sev, sign: s}, nil
}

func (a approver) identity() approval.Identity {
	return approval.Identity{ID: a.id, Issuer: "https://idp.example/" + a.id, Subject: a.id}
}

func signTrust(v *evidence.Verifier, witnessVKey string, ada, bela, cara approver) (raw, payload []byte, err error) {
	doc := trust.Document{
		Log:         trust.Log{Origin: v.Origin(), VKeys: []string{v.CheckpointVerifierKey()}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: witnessVKey}},
		Approvers: []trust.Approver{
			ada.sign.Approver(ada.id, ada.identity().Issuer, ada.id, ada.sev),
			bela.sign.Approver(bela.id, bela.identity().Issuer, bela.id, bela.sev),
			cara.sign.Approver(cara.id, cara.identity().Issuer, cara.id, cara.sev),
		},
		Policy: trust.Policy{CriticalApprovers: 2, MaxDays: 30},
	}
	payload, err = trust.Init(doc)
	if err != nil {
		return nil, nil, err
	}
	raw = payload
	for _, a := range []approver{ada, bela, cara} {
		raw, err = trust.Sign(raw, a.sign)
		if err != nil {
			return nil, nil, err
		}
	}
	if err := trust.VerifyChain([][]byte{raw}, trust.Digest(payload)); err != nil {
		return nil, nil, err
	}
	return raw, payload, nil
}

func signDecisions(ada, bela approver, trustDigest string) (req, appr *evidence.Envelope, err error) {
	st, err := approval.NewRequest(approval.Request{
		Kind:        approval.KindRiskAcceptance,
		Fingerprint: evidence.DigestOf([]byte("wasm-demo-finding")),
		Severity:    "high",
		Issued:      issued,
		Expires:     expires,
		Reason:      "wasm demo",
		TrustDigest: trustDigest,
		Requester:   ada.identity(),
	})
	if err != nil {
		return nil, nil, err
	}
	req, err = approval.SignStatement(ada.sign, st)
	if err != nil {
		return nil, nil, err
	}
	st, err = approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   trustDigest,
		Approver:      bela.identity(),
	})
	if err != nil {
		return nil, nil, err
	}
	appr, err = approval.SignStatement(bela.sign, st)
	if err != nil {
		return nil, nil, err
	}
	return req, appr, nil
}

func mutateExpires(env *evidence.Envelope) (*evidence.Envelope, error) {
	payload := bytes.Clone(env.Payload)
	old := []byte(expires)
	if bytes.Count(payload, old) != 1 {
		return nil, fmt.Errorf("expires %s appears %d times", expires, bytes.Count(payload, old))
	}
	payload = bytes.Replace(payload, old, []byte("2026-06-21"), 1)
	out := *env
	out.Payload = payload
	out.Signatures = append([]evidence.Signature(nil), env.Signatures...)
	return &out, nil
}

func signScan(s *evidence.Signer, cbomArt, evalArt []byte) (cbom, eval *evidence.Envelope, err error) {
	cbomD := evidence.DigestOf(cbomArt)
	evalD := evidence.DigestOf(evalArt)
	st, err := evidence.NewCBOMStatement(cbomD, evidence.CBOMPredicate{
		Format: "CycloneDX", SpecVersion: "1.7", Scanner: evidence.Tool{Name: "pqtrail-wasm-demo", Version: "0.1.0"},
	})
	if err != nil {
		return nil, nil, err
	}
	if cbom, err = evidence.Sign(s, st); err != nil {
		return nil, nil, err
	}
	st, err = evidence.NewEvaluationStatement(evalD, cbomD, evidence.EvaluationPredicate{
		Engine: "opa", EngineVersion: "1.23.2", EvaluationDate: "2026-12-18",
		Evaluations: []evidence.PolicyEvaluation{{
			Policy: "tr-02102-1", PolicyVersion: "2026-01", PolicyDigest: evidence.DigestOf([]byte("policy")), ResultDigest: evidence.DigestOf([]byte("r1")),
		}},
	})
	if err != nil {
		return nil, nil, err
	}
	eval, err = evidence.Sign(s, st)
	return cbom, eval, err
}

func assemble(ctx context.Context, logDir string, signer *evidence.Signer, verifier *evidence.Verifier, trustRaw []byte, decisions []*evidence.Envelope, s scanFiles, cosigners ...evidence.Cosigner) ([]byte, error) {
	log, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = log.Close(context.Background()) }()
	var decIn []evidence.DecisionInput
	var decRaw [][]byte
	var leaves [][]byte
	for _, env := range decisions {
		idx, err := log.AppendEnvelope(ctx, env)
		if err != nil {
			return nil, err
		}
		raw, err := env.Marshal()
		if err != nil {
			return nil, err
		}
		decIn = append(decIn, evidence.DecisionInput{Envelope: env, LogIndex: idx})
		decRaw = append(decRaw, raw)
		leaves = append(leaves, verify.LeafHash(raw))
	}
	digest, err := evidence.DecisionsDigest(leaves)
	if err != nil {
		return nil, err
	}
	rep, err := signReport(signer, s.report, evidence.DigestOf(s.eval), digest, s.evidenceTime)
	if err != nil {
		return nil, err
	}
	var inputs []evidence.BundleInput
	for _, item := range []struct {
		name string
		env  *evidence.Envelope
	}{
		{evidence.EntryCBOM, s.cbomEnv},
		{evidence.EntryEvaluation, s.evalEnv},
		{evidence.EntryReport, rep},
	} {
		idx, err := log.AppendEnvelope(ctx, item.env)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, evidence.BundleInput{Name: item.name, Envelope: item.env, LogIndex: idx})
	}
	bundle, err := evidence.BuildDecisionBundle(ctx, log, inputs, map[string][]byte{
		evidence.EntryCBOM:       s.cbom,
		evidence.EntryEvaluation: s.eval,
		evidence.EntryReport:     s.report,
	}, decIn, [][]byte{trustRaw}, cosigners...)
	if err != nil {
		return nil, err
	}
	if err := log.Close(ctx); err != nil {
		return nil, err
	}
	return packageFromLog(ctx, logDir, bundle, verifier, [][]byte{trustRaw}, decRaw)
}

// scanFiles is one scan: its artifacts and the signed cbom and evaluation.
type scanFiles struct {
	cbom, eval, report []byte
	cbomEnv, evalEnv   *evidence.Envelope
	evidenceTime       string
}

// startWitness runs a test witness whose clock stands at scanTime.
func startWitness(root string, log *evidence.Verifier) (evidence.Cosigner, string, func(), error) {
	at, err := time.Parse(time.RFC3339, scanTime)
	if err != nil {
		return nil, "", nil, err
	}
	dir := filepath.Join(root, "witness")
	if err := witness.GenerateKeys(dir, "witness.example/wasm-demo"); err != nil {
		return nil, "", nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, witness.VKeyFile)) // #nosec G304 -- dir is the temp directory this process created.
	if err != nil {
		return nil, "", nil, err
	}
	vkey := strings.TrimSpace(string(raw))
	key, err := witness.LoadKey(dir)
	if err != nil {
		return nil, "", nil, err
	}
	srv, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{log}, StatePath: filepath.Join(dir, "state.json"), Init: true,
		Now: func() time.Time { return at },
	})
	if err != nil {
		return nil, "", nil, err
	}
	hs := httptest.NewServer(srv.Handler())
	stop := func() {
		hs.Close()
		_ = srv.Close()
	}
	client, err := witness.NewClient(hs.URL, vkey)
	if err != nil {
		stop()
		return nil, "", nil, err
	}
	return client, vkey, stop, nil
}

// witnessedPackage scans the CLI's test CBOM, accepts its critical MD5 finding
// with two approvers and has the bundle checkpoint cosigned.
func witnessedPackage(ctx context.Context, logDir string, signer *evidence.Signer, verifier *evidence.Verifier, trustRaw []byte, trustDigest string, cosigner evidence.Cosigner, witnessVKey string, ada, bela, cara approver) ([]byte, error) {
	raw, err := os.ReadFile("cmd/pqtrail/testdata/fake.cbom.json")
	if err != nil {
		return nil, err
	}
	// The fake scanner's MD5 call has no snippet hash and no source, and a
	// finding without them has no fingerprint to accept.
	text := string(raw)
	const occurrence = `"location": "src/a.ts", "line": 5, "offset": 1`
	const resolved = ` } ] },
      "properties": [ { "name": "pqtrail:resolution", "value": "resolved" } ]`
	old := occurrence + resolved
	if strings.Count(text, old) != 1 {
		return nil, fmt.Errorf("test CBOM no longer has the MD5 occurrence")
	}
	snippet := `, "additionalContext": "node:crypto.createHash pqtrail:snippet=` + evidence.DigestOf([]byte("createHash('md5')")) + `"`
	text = strings.Replace(text, old, occurrence+snippet+` } ] },
      "properties": [ { "name": "pqtrail:resolution", "value": "resolved" }, { "name": "pqtrail:source", "value": "jsts" } ]`, 1)
	bomRaw, err := jcs.Canonicalize([]byte(text))
	if err != nil {
		return nil, err
	}
	refs, err := evalset.ParseRefs([]string{"tr-02102-1@2026-01"})
	if err != nil {
		return nil, err
	}
	out, err := evalset.Run(ctx, "policy", refs, evalset.Input{BOM: bomRaw, BOMDigest: evidence.DigestOf(bomRaw), Date: scanTime[:len("2006-01-02")]})
	if err != nil {
		return nil, err
	}
	fp, pred, err := md5Finding(bomRaw, out)
	if err != nil {
		return nil, err
	}
	s := scanFiles{cbom: bomRaw, eval: out.JSON, report: []byte("# Demo report\n\nOne critical MD5 finding, accepted by two approvers.\n"), evidenceTime: scanTime}
	st, err := evidence.NewCBOMStatement(evidence.DigestOf(s.cbom), evidence.CBOMPredicate{
		Format: "CycloneDX", SpecVersion: "1.7", Scanner: evidence.Tool{Name: "pqtrail-wasm-demo", Version: "0.1.0"},
	})
	if err != nil {
		return nil, err
	}
	if s.cbomEnv, err = evidence.Sign(signer, st); err != nil {
		return nil, err
	}
	if st, err = evidence.NewEvaluationStatement(evidence.DigestOf(s.eval), evidence.DigestOf(s.cbom), pred); err != nil {
		return nil, err
	}
	if s.evalEnv, err = evidence.Sign(signer, st); err != nil {
		return nil, err
	}
	st, err = approval.NewRequest(approval.Request{
		Kind: approval.KindRiskAcceptance, Fingerprint: fp, Severity: "critical", Issued: issued, Expires: expires,
		Reason: "wasm demo", TrustDigest: trustDigest, Requester: cara.identity(),
	})
	if err != nil {
		return nil, err
	}
	req, err := approval.SignStatement(cara.sign, st)
	if err != nil {
		return nil, err
	}
	decisions := []*evidence.Envelope{req}
	for _, a := range []approver{ada, bela} {
		st, err := approval.NewApproval(approval.Approval{RequestDigest: evidence.DigestOf(req.Payload), TrustDigest: trustDigest, Approver: a.identity()})
		if err != nil {
			return nil, err
		}
		env, err := approval.SignStatement(a.sign, st)
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, env)
	}
	trusting, err := verifier.WithWitness(witnessVKey)
	if err != nil {
		return nil, err
	}
	return assemble(ctx, logDir, signer, trusting, trustRaw, decisions, s, cosigner)
}

// md5Finding returns the fingerprint of the one critical MD5 finding and the
// predicate that describes the evaluation.
func md5Finding(bomRaw []byte, out *evalset.Outcome) (string, evidence.EvaluationPredicate, error) {
	first := out.Set.Results[0]
	pred := evidence.EvaluationPredicate{Engine: first.Engine, EngineVersion: first.EngineVersion,
		EvaluationDate: first.EvaluationDate, ContextDigest: out.Set.ContextDigest}
	bom, err := cbom.Parse(bomRaw)
	if err != nil {
		return "", pred, err
	}
	var findings []fingerprint.EvalFinding
	versions := map[string]string{}
	for _, r := range out.Set.Results {
		versions[r.Policy] = r.PolicyVersion
		digest, err := policy.ResultDigest(r)
		if err != nil {
			return "", pred, err
		}
		counts := map[string]int{}
		for _, f := range r.Findings {
			counts[f.Severity]++
			findings = append(findings, fingerprint.EvalFinding{Policy: r.Policy, RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, AssetRef: f.AssetRef})
		}
		pred.Evaluations = append(pred.Evaluations, evidence.PolicyEvaluation{Policy: r.Policy, PolicyVersion: r.PolicyVersion,
			PolicyDigest: r.PolicyDigest, ResultDigest: digest, FindingCounts: counts})
	}
	keys, err := fingerprint.Keys(bom, findings, func(name string) (map[string][]byte, error) {
		return policydata.Files(name, versions[name])
	})
	if err != nil {
		return "", pred, err
	}
	for i, f := range findings {
		if f.RuleID == "TR02102-1-MD5" && f.Severity == "critical" && keys[i].Fingerprint != "" {
			return keys[i].Fingerprint, pred, nil
		}
	}
	return "", pred, fmt.Errorf("the test CBOM has no critical MD5 finding with a fingerprint")
}

func signReport(s *evidence.Signer, reportArt []byte, resultDigest, decisionsDigest, evidenceTime string) (*evidence.Envelope, error) {
	st, err := evidence.NewReportStatement(evidence.DigestOf(reportArt), resultDigest, evidence.ReportPredicate{
		Generator:       evidence.Tool{Name: "pqtrail", Version: "0.1.0"},
		Format:          "markdown",
		DecisionsDigest: decisionsDigest,
		EvidenceTime:    evidenceTime,
	})
	if err != nil {
		return nil, err
	}
	return evidence.Sign(s, st)
}

func packageFromLog(ctx context.Context, logDir string, bundle []byte, verifier *evidence.Verifier, trustRaw, decisions [][]byte) ([]byte, error) {
	seen := map[string]struct{}{}
	rec := recorder{root: logDir, seen: seen}
	if _, err := verify.Verify(ctx, bundle, rec, verifier); err != nil {
		return nil, fmt.Errorf("record tiles: %w", err)
	}
	cp, err := os.ReadFile(filepath.Join(logDir, filepath.FromSlash(layout.CheckpointPath))) // #nosec G304 -- logDir is the temp directory this process created.
	if err != nil {
		return nil, err
	}
	var tiles []verify.Tile
	for path := range seen {
		b, err := os.ReadFile(filepath.Join(logDir, filepath.FromSlash(path))) // #nosec G304 -- logDir is the temp directory this process created.
		if err != nil {
			return nil, err
		}
		tiles = append(tiles, verify.Tile{Path: path, Bytes: b})
	}
	return verify.BuildPackage(bundle, cp, tiles, trustRaw, decisions)
}

func mutateArtifact(pkg []byte) ([]byte, error) {
	return editBundle(pkg, func(b *verify.Bundle) error {
		art := bytes.Clone(b.Artifacts[evidence.EntryCBOM])
		if len(art) == 0 {
			return fmt.Errorf("cbom artifact is empty")
		}
		flipped := false
		for i, c := range art {
			if c >= 'a' && c < 'z' {
				art[i] = c + 1
				flipped = true
				break
			}
		}
		if !flipped {
			return fmt.Errorf("cbom artifact has no letter")
		}
		b.Artifacts[evidence.EntryCBOM] = art
		return nil
	})
}

func mutateSignature(pkg []byte) ([]byte, error) {
	return editBundle(pkg, func(b *verify.Bundle) error {
		for i := range b.Entries {
			if b.Entries[i].Name != evidence.EntryCBOM {
				continue
			}
			if len(b.Entries[i].Envelope.Signatures) == 0 || len(b.Entries[i].Envelope.Signatures[0].Sig) == 0 {
				return fmt.Errorf("cbom envelope has no signature")
			}
			b.Entries[i].Envelope.Signatures[0].Sig = bytes.Clone(b.Entries[i].Envelope.Signatures[0].Sig)
			b.Entries[i].Envelope.Signatures[0].Sig[0] ^= 0x01
			return nil
		}
		return fmt.Errorf("bundle has no cbom entry")
	})
}

func mutateInclusion(pkg []byte) ([]byte, error) {
	return editBundle(pkg, func(b *verify.Bundle) error {
		for i := range b.Entries {
			for j := range b.Entries[i].InclusionProof {
				h := b.Entries[i].InclusionProof[j]
				if len(h) == 0 {
					continue
				}
				b.Entries[i].InclusionProof[j] = bytes.Clone(h)
				b.Entries[i].InclusionProof[j][0] ^= 0x01
				return nil
			}
		}
		return fmt.Errorf("bundle has no inclusion-proof hash")
	})
}

func editBundle(pkg []byte, edit func(*verify.Bundle) error) ([]byte, error) {
	parsed, err := verify.ParsePackage(pkg)
	if err != nil {
		return nil, err
	}
	b, err := verify.ParseBundle([]byte(parsed.Bundle))
	if err != nil {
		return nil, err
	}
	if err := edit(b); err != nil {
		return nil, err
	}
	raw, err := b.Marshal()
	if err != nil {
		return nil, err
	}
	return verify.BuildPackage(raw, []byte(parsed.Checkpoint), parsed.Tiles, parsed.Trust, parsed.Decisions)
}

type recorder struct {
	root string
	seen map[string]struct{}
}

func (r recorder) Read(_ context.Context, path string) ([]byte, error) {
	if path == "" || strings.Contains(path, "..") || strings.HasPrefix(path, "/") || strings.ContainsAny(path, `\:`) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(path))) // #nosec G304 -- root is the temp directory this process created.
	if err != nil {
		return nil, err
	}
	if path != layout.CheckpointPath {
		r.seen[path] = struct{}{}
	}
	return b, nil
}

func mustParse(pkg []byte) error {
	parsed, err := verify.ParsePackage(pkg)
	if err != nil {
		return err
	}
	_, err = verify.ParseBundle([]byte(parsed.Bundle))
	return err
}

func mustIntegrityCode(pkg []byte, keys pubKeys, rootDigest, want string) error {
	raw := verify.VerifyJSON(request(string(pkg), keys, rootDigest))
	if !bytes.Contains(raw, []byte(`"ok":false`)) || !bytes.Contains(raw, []byte(`"code":"`+want+`"`)) {
		return fmt.Errorf("want code %s, got %s", want, raw)
	}
	return nil
}

func request(pkg string, keys pubKeys, trustRoot string, witnesses ...string) []byte {
	if witnesses == nil {
		witnesses = []string{}
	}
	raw, err := json.Marshal(map[string]any{
		"package":     pkg,
		"ed25519":     keys.ed,
		"mldsa65":     keys.ml,
		"checkpoint":  strings.TrimSpace(keys.vkey),
		"witnesses":   witnesses,
		"trustRoot":   trustRoot,
		"allowLegacy": false,
	})
	if err != nil {
		panic(err)
	}
	return raw
}
