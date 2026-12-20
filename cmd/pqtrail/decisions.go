package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/cbom"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/policy"
	"pqtrail/internal/report"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
)

const acceptedStatus = "kabul edildi"

// decisionSet is the trust chain and the logged decision envelopes a scan
// or a verifier applies. Envelopes are in the order they appear in the bundle.
type decisionSet struct {
	doc      *trust.Document
	digest   string
	rawTrust [][]byte
	envs     []*evidence.Envelope
	indexes  []uint64
	// when is the evidence time T the report was rendered with.
	when time.Time
}

// loadTrustChain reads version-ordered trust envelopes, checks them against
// root, and returns the latest document. The document must name this log.
func loadTrustChain(paths []string, root, origin, vkey string) (*trust.Document, string, [][]byte, error) {
	if len(paths) == 0 || root == "" {
		return nil, "", nil, usageError{"--trust and --trust-root are both required"}
	}
	raws := make([][]byte, len(paths))
	for i, p := range paths {
		b, err := readLimited(p, 4<<20)
		if err != nil {
			return nil, "", nil, err
		}
		raws[i] = b
	}
	doc, digest, err := trustFrom(raws, root, origin, vkey)
	if err != nil {
		return nil, "", nil, err
	}
	return doc, digest, raws, nil
}

// trustFrom checks raws as a trust chain anchored at root and bound to origin.
func trustFrom(raws [][]byte, root, origin, vkey string) (*trust.Document, string, error) {
	if err := trust.VerifyChain(raws, root); err != nil {
		return nil, "", err
	}
	env, err := evidence.ParseEnvelope(raws[len(raws)-1])
	if err != nil {
		return nil, "", fmt.Errorf("trust envelope: %w", err)
	}
	if env.PayloadType != trust.PayloadType {
		return nil, "", fmt.Errorf("trust envelope: payload type %s", env.PayloadType)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, "", err
	}
	if doc.Log.Origin != origin {
		return nil, "", fmt.Errorf("trust file is for log %s, this log is %s", doc.Log.Origin, origin)
	}
	bound := false
	for _, k := range doc.Log.VKeys {
		if k == vkey {
			bound = true
			break
		}
	}
	if !bound {
		return nil, "", errors.New("trust file does not name this log's checkpoint key")
	}
	return doc, trust.Digest(env.Payload), nil
}

// readDecisions loads decision envelopes and finds each one in the log.
func readDecisions(ctx context.Context, lg *evidence.Log, size uint64, paths []string) ([]*evidence.Envelope, []uint64, error) {
	if len(paths) == 0 {
		return nil, nil, usageError{"--decision is required with --trust"}
	}
	envs := make([]*evidence.Envelope, len(paths))
	idxs := make([]uint64, len(paths))
	seen := map[string]struct{}{}
	for i, p := range paths {
		b, err := readLimited(p, 4<<20)
		if err != nil {
			return nil, nil, err
		}
		env, err := evidence.ParseEnvelope(b)
		if err != nil {
			return nil, nil, fmt.Errorf("--decision %s: %w", p, err)
		}
		canon, err := env.Marshal()
		if err != nil {
			return nil, nil, err
		}
		if _, ok := seen[string(canon)]; ok {
			return nil, nil, fmt.Errorf("--decision %s: duplicate envelope", p)
		}
		seen[string(canon)] = struct{}{}
		idx, err := evidence.FindEntry(ctx, lg.Dir(), size, canon)
		if err != nil {
			return nil, nil, fmt.Errorf("--decision %s: %w", p, err)
		}
		envs[i] = env
		idxs[i] = idx
	}
	return envs, idxs, nil
}

func splitDecisions(envs []*evidence.Envelope) (req, appr, rev, cons []*evidence.Envelope, err error) {
	for _, env := range envs {
		if env.PayloadType != evidence.PayloadType {
			return nil, nil, nil, nil, fmt.Errorf("decision payload type %s", env.PayloadType)
		}
		st, err := evidence.ParseStatement(env.Payload)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		switch st.PredicateType {
		case approval.PredicateRequest:
			req = append(req, env)
		case approval.PredicateApproval:
			appr = append(appr, env)
		case approval.PredicateRevocation:
			rev = append(rev, env)
		case approval.PredicateConsumption:
			cons = append(cons, env)
		default:
			return nil, nil, nil, nil, fmt.Errorf("decision predicate %s", st.PredicateType)
		}
	}
	if len(req) == 0 {
		return nil, nil, nil, nil, errors.New("decision set has no approval request")
	}
	return req, appr, rev, cons, nil
}

// findingKey identifies one finding row. The fingerprint is empty when the
// asset has no stable location hash.
type findingKey struct {
	fp       string
	severity string
	deadline string
	unhashed string
}

func findingKeys(policyRoot string, bom *cbom.BOM, results []*policy.Result) ([]findingKey, error) {
	findings := make([]fingerprint.EvalFinding, 0)
	for _, r := range results {
		for _, f := range r.Findings {
			findings = append(findings, fingerprint.EvalFinding{
				Policy: r.Policy, RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, AssetRef: f.AssetRef,
			})
		}
	}
	files := map[string]map[string][]byte{}
	got, err := fingerprint.Keys(bom, findings, func(name string) (map[string][]byte, error) {
		return policyFiles(files, policyRoot, name)
	})
	if err != nil {
		return nil, err
	}
	out := make([]findingKey, len(got))
	for i, k := range got {
		out[i] = findingKey{fp: k.Fingerprint, severity: k.Severity, deadline: k.Deadline, unhashed: k.Unhashed}
	}
	return out, nil
}

// matchRecordedPolicy rejects a verifier policy whose manifest digest is not
// the digest stored in the signed evaluation. Fingerprints are not recomputed
// on that path, so a different policy cannot silently change a decision.
func matchRecordedPolicy(root string, results []*policy.Result) error {
	cache := map[string]map[string][]byte{}
	for _, r := range results {
		files, err := policyFiles(cache, root, r.Policy)
		if err != nil {
			return err
		}
		if err := fingerprint.MatchPolicy(r.Policy, files, r.PolicyDigest); err != nil {
			return err
		}
	}
	return nil
}

func policyFiles(cache map[string]map[string][]byte, root, name string) (map[string][]byte, error) {
	if got, ok := cache[name]; ok {
		return got, nil
	}
	dir := filepath.Join(root, name)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 G703 -- path is a policy pack inside the operator's policy root.
		if err != nil {
			return nil, err
		}
		files[name+"/"+e.Name()] = b
	}
	cache[name] = files
	return files, nil
}

// applyDecisions evaluates decisions at evidence time and marks accepted
// findings. The evaluation result is not an input to the status, and this
// function does not change it. warn receives one line per finding that cannot
// be fingerprinted and per request that does not accept a finding.
func applyDecisions(data *report.Data, keys []findingKey, in approval.Input, warn io.Writer) error {
	refs := make([]approval.FindingRef, 0, len(keys))
	seen := map[string]approval.FindingRef{}
	for _, k := range keys {
		if k.fp == "" {
			fmt.Fprintf(warn, "warning: risk acceptance cannot cover this finding: %s\n", oneLine(k.unhashed))
			continue
		}
		ref := approval.FindingRef{Fingerprint: k.fp, Severity: k.severity, Deadline: k.deadline}
		if prev, ok := seen[k.fp]; ok {
			if prev.Severity != ref.Severity || prev.Deadline != ref.Deadline {
				return fmt.Errorf("fingerprint %s has two severities or deadlines", k.fp)
			}
			continue
		}
		seen[k.fp] = ref
		refs = append(refs, ref)
	}
	in.Findings = refs
	outcomes, err := approval.Evaluate(in)
	if err != nil {
		return err
	}
	accepted := map[string]approval.Outcome{}
	for _, o := range outcomes {
		if o.Kind != approval.KindRiskAcceptance {
			continue
		}
		if o.Status != approval.StatusAccepted {
			fmt.Fprintf(warn, "warning: request %s is %s\n", shortDigest(o.RequestDigest), o.Status)
			continue
		}
		if _, ok := accepted[o.Fingerprint]; ok {
			return fmt.Errorf("two acceptances for %s", o.Fingerprint)
		}
		accepted[o.Fingerprint] = o
	}
	if len(data.Findings) != len(keys) {
		return fmt.Errorf("report has %d findings, fingerprint list has %d", len(data.Findings), len(keys))
	}
	for i := range data.Findings {
		o, ok := accepted[keys[i].fp]
		if !ok {
			continue
		}
		ids := make([]string, len(o.Approvers))
		for j, a := range o.Approvers {
			ids[j] = a.ID
		}
		data.Findings[i].Acceptance = &report.Acceptance{Status: acceptedStatus, Approvers: ids, Expires: o.Expires}
	}
	return nil
}

func shortDigest(d string) string {
	if len(d) > 23 {
		return d[:23]
	}
	return d
}

func decisionsDigest(envs []*evidence.Envelope) (string, error) {
	hashes := make([][]byte, len(envs))
	for i, env := range envs {
		h, err := evidence.EnvelopeLeafHash(env)
		if err != nil {
			return "", err
		}
		hashes[i] = h
	}
	return evidence.DecisionsDigest(hashes)
}

func approverIdentity(doc *trust.Document, s *trust.Signer) (approval.Identity, error) {
	if s == nil || s.MLDSAPublic() == nil {
		return approval.Identity{}, errors.New("approver key is incomplete")
	}
	ed := base64.StdEncoding.EncodeToString(s.Ed25519Public())
	ml := base64.StdEncoding.EncodeToString(s.MLDSAPublic().Bytes())
	for _, a := range doc.Approvers {
		if a.Ed25519 == ed && a.MLDSA65 == ml {
			return approval.Identity{ID: a.ID, Issuer: a.OIDC.Issuer, Subject: a.OIDC.Subject}, nil
		}
	}
	return approval.Identity{}, errors.New("this key is not an approver in the trust file")
}

func requestDigest(env *evidence.Envelope) (string, error) {
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return "", err
	}
	if st.PredicateType != approval.PredicateRequest {
		return "", errors.New("file is not an approval request")
	}
	return evidence.DigestOf(env.Payload), nil
}

// logSize reads the current checkpoint size. The checkpoint is the log's own
// note: witness lines are not required to be present on it.
func logSize(ctx context.Context, lg *evidence.Log, v *evidence.Verifier) (uint64, error) {
	raw, err := lg.Checkpoint(ctx)
	if err != nil {
		return 0, err
	}
	cp, err := evidence.ParseCheckpoint(raw, v)
	if err != nil {
		return 0, err
	}
	return cp.Size, nil
}

func civilDate(t time.Time) string { return t.UTC().Format("2006-01-02") }

// markDecisionFailure records a checkDecisionSet error on the matching check.
// A policy or evaluation failure does not rewrite a trust chain that still verifies.
func markDecisionFailure(checks []verify.Check, ver *evidence.Verified, trustRoot string, v *evidence.Verifier, err error) []verify.Check {
	code := decisionErrorCode(err)
	if _, _, chainErr := trustFrom(ver.Trust, trustRoot, v.Origin(), v.CheckpointVerifierKey()); chainErr != nil {
		return verify.SetCheck(checks, verify.CheckTrustChain, verify.CheckFailed, trustRoot, decisionErrorCode(chainErr))
	}
	checks = verify.SetCheck(checks, verify.CheckTrustChain, verify.CheckPassed, trustRoot, "")
	return verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckFailed, decisionValidityKeyID(ver), code)
}

// decisionValidityKeyID is the request digest of the first verified request.
// An empty string is used when that digest is not available.
func decisionValidityKeyID(ver *evidence.Verified) string {
	if ver == nil || len(ver.Decisions) == 0 {
		return ""
	}
	envs := make([]*evidence.Envelope, len(ver.Decisions))
	for i := range ver.Decisions {
		envs[i] = ver.Decisions[i].Envelope
	}
	req, _, _, _, err := splitDecisions(envs)
	if err != nil || len(req) == 0 || req[0] == nil {
		return ""
	}
	return evidence.DigestOf(req[0].Payload)
}

func decisionErrorCode(err error) string {
	if err == nil {
		return ""
	}
	for _, s := range []error{
		fingerprint.ErrPolicyContent,
		trust.ErrBadSignature,
		trust.ErrMissingSignature,
		trust.ErrWrongRoot,
		trust.ErrUnknownSigner,
		trust.ErrMalformed,
		trust.ErrSkippedVersion,
		trust.ErrForkedVersion,
		trust.ErrMissingPossession,
		approval.ErrBadSignature,
		approval.ErrMalformed,
		approval.ErrTrustMismatch,
	} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return err.Error()
}

// checkDecisionSet verifies approver signatures, the trust binding and the
// current finding severity of a bundle that carries decisions. A bundle
// without decisions rejects a root.
func checkDecisionSet(ver *evidence.Verified, trustRoot string, v *evidence.Verifier, policyRoot string, set *evalset.Set) error {
	if len(ver.Decisions) == 0 {
		if trustRoot != "" {
			return usageError{"--trust-root is for a bundle that carries decisions"}
		}
		return nil
	}
	if trustRoot == "" {
		return errors.New("this bundle carries decisions; pass --trust-root")
	}
	if policyRoot == "" || set == nil {
		return errors.New("decisions: pass --policy-root; the bundle must carry the evaluation")
	}
	raw, ok := ver.Artifacts[evidence.EntryCBOM]
	if !ok {
		return errors.New("decisions: bundle carries no CBOM artifact")
	}
	bom, err := cbom.Parse(raw)
	if err != nil {
		return err
	}
	if err := matchRecordedPolicy(policyRoot, set.Results); err != nil {
		return err
	}
	keys, err := findingKeys(policyRoot, bom, set.Results)
	if err != nil {
		return err
	}
	in, err := decisionInput(ver, trustRoot, v)
	if err != nil {
		return err
	}
	if err := applyDecisions(&report.Data{Findings: make([]report.Finding, len(keys))}, keys, in, io.Discard); err != nil {
		return fmt.Errorf("decisions: %w", err)
	}
	return nil
}

// decisionSetValid reports whether every evaluated request is accepted.
// A revoked, expired or insufficient request is not a verify error; the
// check line still has to say failed, matching the WASM decisionResults.
func decisionSetValid(ver *evidence.Verified, trustRoot string, v *evidence.Verifier, policyRoot string, set *evalset.Set) (bool, string, error) {
	raw, ok := ver.Artifacts[evidence.EntryCBOM]
	if !ok {
		return false, "", errors.New("decisions: bundle carries no CBOM artifact")
	}
	bom, err := cbom.Parse(raw)
	if err != nil {
		return false, "", err
	}
	keys, err := findingKeys(policyRoot, bom, set.Results)
	if err != nil {
		return false, "", err
	}
	in, err := decisionInput(ver, trustRoot, v)
	if err != nil {
		return false, "", err
	}
	refs := make([]approval.FindingRef, 0, len(keys))
	seen := map[string]approval.FindingRef{}
	for _, k := range keys {
		if k.fp == "" {
			continue
		}
		ref := approval.FindingRef{Fingerprint: k.fp, Severity: k.severity, Deadline: k.deadline}
		if prev, ok := seen[k.fp]; ok {
			if prev.Severity != ref.Severity || prev.Deadline != ref.Deadline {
				return false, "", fmt.Errorf("fingerprint %s has two severities or deadlines", k.fp)
			}
			continue
		}
		seen[k.fp] = ref
		refs = append(refs, ref)
	}
	in.Findings = refs
	outcomes, err := approval.Evaluate(in)
	if err != nil {
		return false, "", err
	}
	for _, o := range outcomes {
		if o.Status != approval.StatusAccepted {
			return false, string(o.Status), nil
		}
	}
	return true, "", nil
}

func decisionInput(ver *evidence.Verified, trustRoot string, v *evidence.Verifier) (approval.Input, error) {
	doc, digest, err := trustFrom(ver.Trust, trustRoot, v.Origin(), v.CheckpointVerifierKey())
	if err != nil {
		return approval.Input{}, err
	}
	envs := make([]*evidence.Envelope, len(ver.Decisions))
	for i := range ver.Decisions {
		envs[i] = ver.Decisions[i].Envelope
	}
	req, appr, rev, cons, err := splitDecisions(envs)
	if err != nil {
		return approval.Input{}, err
	}
	when, err := recordedEvidenceTime(ver)
	if err != nil {
		return approval.Input{}, err
	}
	return approval.Input{
		Trust: doc, TrustDigest: digest, Time: when, Log: v,
		Requests: req, Approvals: appr, Revocations: rev, Consumptions: cons,
	}, nil
}

// recordedEvidenceTime is the T stored in the signed report predicate.
// The parse is verify.RecordedEvidenceTime, which the WASM verifier uses too.
// It is not the newest witness time on the bundle checkpoint: that checkpoint
// is cosigned again after the report is rendered, and the later time can fall
// on the next UTC day.
func recordedEvidenceTime(ver *evidence.Verified) (time.Time, error) {
	t, err := verify.RecordedEvidenceTime(ver)
	if err == nil {
		return t, nil
	}
	switch {
	case errors.Is(err, verify.ErrNoReport):
		return time.Time{}, errors.New("decisions: no report statement")
	case errors.Is(err, verify.ErrNoEvidenceTime):
		return time.Time{}, errors.New("decisions: report records no evidence time")
	case errors.Is(err, verify.ErrBadEvidenceTime):
		return time.Time{}, fmt.Errorf("decisions: evidence time %q is not UTC RFC3339", quotedEvidenceTime(err))
	default:
		return time.Time{}, err
	}
}

// quotedEvidenceTime is the time text wrapped beside ErrBadEvidenceTime.
func quotedEvidenceTime(err error) string {
	s := err.Error()
	i := strings.LastIndex(s, ": ")
	if i < 0 {
		return ""
	}
	raw, unqErr := strconv.Unquote(s[i+2:])
	if unqErr != nil {
		return s[i+2:]
	}
	return raw
}

// prepareDecisions checks the trust file and the logged envelopes, asks the
// witness for the evidence time, and rewrites the report so accepted findings
// show that status. The evaluation artifact is left as Produce wrote it.
func prepareDecisions(ctx context.Context, a *Artifacts, cfg scanConfig, signer *evidence.Signer, cosigners []evidence.Cosigner, witnessFiles []string, logDir string, decisions, trustFiles []string, trustRoot string, warn io.Writer) (*decisionSet, error) {
	v, err := withWitnesses(signer.Verifier(), witnessFiles)
	if err != nil {
		return nil, err
	}
	lg, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lg.Close(ctx) }()
	size, err := logSize(ctx, lg, v)
	if err != nil {
		return nil, err
	}
	envs, idxs, err := readDecisions(ctx, lg, size, decisions)
	if err != nil {
		return nil, err
	}
	when, err := evidence.WitnessTime(ctx, lg, v, cosigners...)
	if err != nil {
		return nil, err
	}
	doc, digest, raws, err := loadTrustChain(trustFiles, trustRoot, v.Origin(), v.CheckpointVerifierKey())
	if err != nil {
		return nil, err
	}
	req, appr, rev, cons, err := splitDecisions(envs)
	if err != nil {
		return nil, err
	}
	keys, err := findingKeys(cfg.policyRoot, a.Eval.BOM, a.Eval.Set.Results)
	if err != nil {
		return nil, err
	}
	data := reportData(a, cfg)
	if err := applyDecisions(&data, keys, approval.Input{
		Trust: doc, TrustDigest: digest, Time: when, Log: v,
		Requests: req, Approvals: appr, Revocations: rev, Consumptions: cons,
	}, warn); err != nil {
		return nil, err
	}
	a.Report = report.Render(data)
	a.ReportDigest = sha256Digest(a.Report)
	return &decisionSet{doc: doc, digest: digest, rawTrust: raws, envs: envs, indexes: idxs, when: when}, nil
}
