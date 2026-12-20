// Command gensample writes the public demo package under demo/wasm-verify.
// Private keys stay in a temporary directory and are not written here.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
)

const (
	issued  = "2026-06-01"
	expires = "2026-06-20"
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
	trustRaw, payload, err := signTrust(verifier, ada, bela, cara)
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

	cbomArt := []byte(`{"demo":"wasm","kind":"cbom"}`)
	evalArt := []byte(`{"demo":"wasm","kind":"result"}`)
	reportArt := []byte(`{"demo":"wasm","kind":"report"}`)
	cbomEnv, evalEnv, err := signScan(signer, cbomArt, evalArt)
	if err != nil {
		return err
	}

	valid, err := assemble(ctx, filepath.Join(root, "valid-log"), signer, verifier, trustRaw, []*evidence.Envelope{reqEnv, apprEnv}, cbomEnv, evalEnv, cbomArt, evalArt, reportArt)
	if err != nil {
		return err
	}
	expired, err := assemble(ctx, filepath.Join(root, "expiry-log"), signer, verifier, trustRaw, []*evidence.Envelope{badReq, apprEnv}, cbomEnv, evalEnv, cbomArt, evalArt, reportArt)
	if err != nil {
		return err
	}
	artifact, err := mutateArtifact(valid)
	if err != nil {
		return err
	}
	signature, err := mutateSignature(valid)
	if err != nil {
		return err
	}
	inclusion, err := mutateInclusion(valid)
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
		"valid-package.json":     valid,
		"corrupt-artifact.json":  artifact,
		"corrupt-expiry.json":    expired,
		"corrupt-signature.json": signature,
		"corrupt-inclusion.json": inclusion,
		"corrupt-package.json":   artifact,
		"trust-root":             []byte(rootDigest + "\n"),
		"ed25519.pub":            ed,
		"mldsa65.pub":            ml,
		"checkpoint.vkey":        vkey,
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
	good := verify.VerifyJSON(request(string(valid), keys, rootDigest))
	if !bytes.Contains(good, []byte(`"ok":true`)) {
		return fmt.Errorf("valid sample rejected: %s", good)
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

func signTrust(v *evidence.Verifier, ada, bela, cara approver) (raw, payload []byte, err error) {
	doc := trust.Document{
		Log:         trust.Log{Origin: v.Origin(), VKeys: []string{v.CheckpointVerifierKey()}},
		TimeSources: []trust.TimeSource{},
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

func assemble(ctx context.Context, logDir string, signer *evidence.Signer, verifier *evidence.Verifier, trustRaw []byte, decisions []*evidence.Envelope, cbom, eval *evidence.Envelope, cbomArt, evalArt, reportArt []byte) ([]byte, error) {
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
	rep, err := signReport(signer, reportArt, evidence.DigestOf(evalArt), digest)
	if err != nil {
		return nil, err
	}
	var inputs []evidence.BundleInput
	for _, item := range []struct {
		name string
		env  *evidence.Envelope
	}{
		{evidence.EntryCBOM, cbom},
		{evidence.EntryEvaluation, eval},
		{evidence.EntryReport, rep},
	} {
		idx, err := log.AppendEnvelope(ctx, item.env)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, evidence.BundleInput{Name: item.name, Envelope: item.env, LogIndex: idx})
	}
	bundle, err := evidence.BuildDecisionBundle(ctx, log, inputs, map[string][]byte{
		evidence.EntryCBOM:       cbomArt,
		evidence.EntryEvaluation: evalArt,
		evidence.EntryReport:     reportArt,
	}, decIn, [][]byte{trustRaw})
	if err != nil {
		return nil, err
	}
	if err := log.Close(ctx); err != nil {
		return nil, err
	}
	return packageFromLog(ctx, logDir, bundle, verifier, [][]byte{trustRaw}, decRaw)
}

func signReport(s *evidence.Signer, reportArt []byte, resultDigest, decisionsDigest string) (*evidence.Envelope, error) {
	st, err := evidence.NewReportStatement(evidence.DigestOf(reportArt), resultDigest, evidence.ReportPredicate{
		Generator:       evidence.Tool{Name: "pqtrail", Version: "0.1.0"},
		Format:          "markdown",
		DecisionsDigest: decisionsDigest,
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

func request(pkg string, keys pubKeys, trustRoot string) []byte {
	raw, err := json.Marshal(map[string]any{
		"package":     pkg,
		"ed25519":     keys.ed,
		"mldsa65":     keys.ml,
		"checkpoint":  strings.TrimSpace(keys.vkey),
		"witnesses":   []string{},
		"trustRoot":   trustRoot,
		"allowLegacy": false,
	})
	if err != nil {
		panic(err)
	}
	return raw
}
