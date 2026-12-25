package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	policydata "pqtrail/policy"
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
	// older[i] is a cosigned checkpoint that dates envs[i], a consumption, or nil.
	older [][]byte
	// when is the evidence time the report was rendered with.
	when time.Time
	// keys and input are what the report was rendered from, so the scan can
	// repeat the decision at the time the bundle checkpoint was cosigned.
	keys  []findingKey
	input approval.Input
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
	files := map[policy.Ref]map[string][]byte{}
	refs := map[string]policy.Ref{} // a set holds a policy once
	for _, r := range results {
		refs[r.Policy] = policy.Ref{Name: r.Policy, Version: r.PolicyVersion}
	}
	got, err := fingerprint.Keys(bom, findings, func(name string) (map[string][]byte, error) {
		return policyFiles(files, policyRoot, refs[name])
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
	cache := map[policy.Ref]map[string][]byte{}
	for _, r := range results {
		files, err := policyFiles(cache, root, policy.Ref{Name: r.Policy, Version: r.PolicyVersion})
		if err != nil {
			return err
		}
		if err := fingerprint.MatchPolicy(r.Policy, files, r.PolicyDigest); err != nil {
			return err
		}
	}
	return nil
}

// policyFiles reads the top-level files of a pack, keyed "<name>/<filename>".
func policyFiles(cache map[policy.Ref]map[string][]byte, root string, ref policy.Ref) (map[string][]byte, error) {
	if got, ok := cache[ref]; ok {
		return got, nil
	}
	if _, err := policy.ParseRef(ref.String()); err != nil { // the evidence names it
		return nil, err
	}
	dir := policy.Dir(root, ref)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", ref, err)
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
		files[ref.Name+"/"+e.Name()] = b
	}
	if err := policydata.CheckVersion(files[ref.Name+"/data.json"], ref.Name, ref.Version); err != nil {
		return nil, fmt.Errorf("%w: %w", fingerprint.ErrPolicyContent, err)
	}
	cache[ref] = files
	return files, nil
}

// findingRefs lists the findings that have a fingerprint, each one once.
func findingRefs(keys []findingKey) ([]approval.FindingRef, error) {
	refs := make([]approval.FindingRef, 0, len(keys))
	seen := map[string]approval.FindingRef{}
	for _, k := range keys {
		if k.fp == "" {
			continue
		}
		ref := approval.FindingRef{Fingerprint: k.fp, Severity: k.severity, Deadline: k.deadline}
		if prev, ok := seen[k.fp]; ok {
			if prev.Severity != ref.Severity || prev.Deadline != ref.Deadline {
				return nil, fmt.Errorf("fingerprint %s has two severities or deadlines", k.fp)
			}
			continue
		}
		seen[k.fp] = ref
		refs = append(refs, ref)
	}
	return refs, nil
}

// applyDecisions evaluates decisions at evidence time and marks accepted
// findings. The evaluation result is not an input to the status, and this
// function does not change it. warn receives one line per finding that cannot
// be fingerprinted and per risk acceptance whose status does not pass.
func applyDecisions(data *report.Data, keys []findingKey, in approval.Input, warn io.Writer) error {
	for _, k := range keys {
		if k.fp == "" {
			fmt.Fprintf(warn, "warning: risk acceptance cannot cover this finding: %s\n", oneLine(k.unhashed))
		}
	}
	refs, err := findingRefs(keys)
	if err != nil {
		return err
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
			if v := o.Verdict(); !v.Passes() {
				fmt.Fprintf(warn, "warning: request %s is %s\n", shortDigest(o.RequestDigest), v)
			}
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
	keyID := decisionValidityKeyID(ver)
	var logged loggedDecisionError
	if errors.As(err, &logged) {
		keyID = logged.request
	}
	return verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckFailed, keyID, code)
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
		approval.ErrTwoConsumptions,
		approval.ErrUnapprovedConsumption,
		approval.ErrConsumptionNotWitnessed,
		verify.ErrDecisionNotWitnessed,
		verify.ErrEvidenceAfterWitness,
		verify.ErrEvidenceTooOld,
		verify.ErrRevokedInLog,
		verify.ErrConsumedBeforeApproval,
		verify.ErrMultipleConsumptions,
		verify.ErrNoEvidenceTime,
		verify.ErrBadEvidenceTime,
	} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return err.Error()
}

// checkDecisionSet verifies approver signatures, the trust binding, the
// current finding severity and the decision time of a bundle that carries
// decisions. A bundle without decisions rejects a root.
func checkDecisionSet(ver *evidence.Verified, trustRoot string, v *evidence.Verifier, policyRoot string, set *evalset.Set, maxSkew time.Duration) error {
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
	_, timeErr := verify.DecisionTime(ver, maxSkew)
	err = applyDecisions(&report.Data{Findings: make([]report.Finding, len(keys))}, keys, in, io.Discard)
	if err != nil {
		return fmt.Errorf("decisions: %w", err)
	}
	if timeErr != nil {
		return fmt.Errorf("decisions: %w", timeErr)
	}
	return nil
}

// decisionSetVerdict evaluates the decisions of ver and returns their
// decisionVerdict. scan and verify both use it, so that they agree on a bundle.
func decisionSetVerdict(ver *evidence.Verified, trustRoot string, v *evidence.Verifier, policyRoot string, set *evalset.Set) (reason string, notes []string, err error) {
	raw, ok := ver.Artifacts[evidence.EntryCBOM]
	if !ok {
		return "", nil, errors.New("decisions: bundle carries no CBOM artifact")
	}
	bom, err := cbom.Parse(raw)
	if err != nil {
		return "", nil, err
	}
	keys, err := findingKeys(policyRoot, bom, set.Results)
	if err != nil {
		return "", nil, err
	}
	in, err := decisionInput(ver, trustRoot, v)
	if err != nil {
		return "", nil, err
	}
	if in.Findings, err = findingRefs(keys); err != nil {
		return "", nil, err
	}
	outcomes, err := approval.Evaluate(in)
	if err != nil {
		return "", nil, err
	}
	reason, notes = decisionVerdict(outcomes)
	return reason, notes, nil
}

// decisionVerdict returns the first status that does not pass, or "" when all
// pass, and one information line per request that passes without being
// accepted. The WASM verifier uses the same approval.Outcome.Verdict.
func decisionVerdict(outcomes []approval.Outcome) (reason string, notes []string) {
	for _, o := range outcomes {
		v := o.Verdict()
		if !v.Passes() {
			if reason == "" {
				reason = cmp.Or(string(v), "unknown status")
			}
			continue
		}
		if note := v.Note(); note != "" {
			notes = append(notes, fmt.Sprintf("%s (request %s)", note, shortDigest(o.RequestDigest)))
		}
	}
	return reason, notes
}

// decisionValidity is the check line of a verdict's reason.
func decisionValidity(checks []verify.Check, keyID, reason string) []verify.Check {
	if reason == "" {
		return verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckPassed, keyID, "")
	}
	return verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckFailed, keyID, reason)
}

func printNotes(w io.Writer, notes, warnings []string) {
	for _, n := range notes {
		fmt.Fprintf(w, "   note: %s\n", n)
	}
	for _, n := range warnings {
		fmt.Fprintf(w, "   warning: %s\n", n)
	}
}

// logFiles reads log-relative paths below one directory.
type logFiles struct{ fs.FS }

func (l logFiles) Read(_ context.Context, p string) ([]byte, error) { return fs.ReadFile(l.FS, p) }

// loggedDecisionError names the request about which the log says more than the
// bundle.
type loggedDecisionError struct {
	request string
	err     error
}

func (e loggedDecisionError) Error() string {
	return fmt.Sprintf("decisions: %s: request %s", e.err, e.request)
}

func (e loggedDecisionError) Unwrap() error { return e.err }

// checkLoggedConsumptions searches the log up to the bundle checkpoint for
// every consumption of the actions in the bundle. The bundle may hold a later
// one, or none: the first one must come after the approvals, and all must have
// the same payload. As with revocations, a consumption counts whoever signed
// it. Only the log owner writes the log, and it could otherwise spoil its own
// signature.
//
// Records with one payload are one consumption: a retried request can log it
// again. The payload holds the random id of the use, so a second use has
// another one and fails, and so does one id for two requests. A record from
// before use ids does not have it: there a second use looks like a repetition,
// and a warning says so. The notes name every repetition.
func checkLoggedConsumptions(ctx context.Context, ver *evidence.Verified, logDir, trustRoot string, v *evidence.Verifier) (notes, warnings []string, err error) {
	actions := map[string]bool{}
	for _, d := range ver.Decisions {
		if d.Statement.PredicateType != approval.PredicateRequest {
			continue
		}
		var r approval.Request
		if err := d.Statement.DecodePredicate(&r); err != nil {
			return nil, nil, err
		}
		if r.Kind == approval.KindAction {
			actions[evidence.DigestOf(d.Envelope.Payload)] = true
		}
	}
	if len(actions) == 0 {
		return nil, nil, nil
	}
	found, err := verify.LoggedConsumptions(ctx, logFiles{os.DirFS(logDir)}, ver)
	if err != nil {
		return nil, nil, fmt.Errorf("searching the log for consumptions: %w", err)
	}
	in, err := decisionInput(ver, trustRoot, v)
	if err != nil {
		return nil, nil, err
	}
	payloads := map[string]string{} // of the first record per request
	uses := map[string]string{}     // use id to request
	legacy := map[string]bool{}
	records := map[string]int{}
	var requests []string // in log order
	var again error
	for _, c := range found { // in log order
		if !actions[c.RequestDigest] {
			continue
		}
		records[c.RequestDigest]++
		if c.UseID == "" {
			legacy[c.RequestDigest] = true
		} else if other, ok := uses[c.UseID]; ok && other != c.RequestDigest {
			if again == nil {
				again = loggedDecisionError{c.RequestDigest, verify.ErrMultipleConsumptions}
			}
		} else {
			uses[c.UseID] = c.RequestDigest
		}
		payload := evidence.DigestOf(c.Envelope.Payload)
		if first, ok := payloads[c.RequestDigest]; ok {
			if payload != first && again == nil {
				again = loggedDecisionError{c.RequestDigest, verify.ErrMultipleConsumptions}
			}
			continue
		}
		payloads[c.RequestDigest] = payload
		requests = append(requests, c.RequestDigest)
		ok, err := approval.ApprovedBefore(in, c.RequestDigest, c.Index)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			return nil, nil, loggedDecisionError{c.RequestDigest, verify.ErrConsumedBeforeApproval}
		}
	}
	if again != nil {
		return nil, nil, again
	}
	for _, r := range requests {
		n := records[r]
		switch {
		case n > 1 && legacy[r]:
			notes = append(notes, fmt.Sprintf("the consumption is logged %d times with the same statement and counts once; the log does not show whether the approval was used again (request %s)", n, shortDigest(r)))
		case n > 1:
			notes = append(notes, fmt.Sprintf("the consumption is logged %d times with the same statement and use id and counts once (request %s)", n, shortDigest(r)))
		}
		if legacy[r] {
			warnings = append(warnings, fmt.Sprintf("%s: a second use of the approval would look like a repeated record (request %s)", verify.WarnLegacyConsumption, shortDigest(r)))
		}
	}
	return notes, warnings, nil
}

// checkLoggedRevocations searches the log up to the bundle checkpoint for a
// revocation the bundle leaves out. Only a revocation that the packaged trust
// file proves powerless is passed over (review-F4-4 O1). One that it cannot
// judge, for example because it names a later trust version, counts: leaving
// it out of the bundle must not make the decision valid.
func checkLoggedRevocations(ctx context.Context, ver *evidence.Verified, logDir, trustRoot string, v *evidence.Verifier) error {
	if len(ver.Decisions) == 0 {
		return nil
	}
	left, err := verify.LoggedRevocations(ctx, logFiles{os.DirFS(logDir)}, ver)
	if err != nil {
		return fmt.Errorf("searching the log for revocations: %w", err)
	}
	if len(left) == 0 {
		return nil
	}
	in, err := decisionInput(ver, trustRoot, v)
	if err != nil {
		return err
	}
	requests := make(map[string]*evidence.Envelope, len(in.Requests))
	for _, r := range in.Requests {
		requests[evidence.DigestOf(r.Payload)] = r
	}
	shown := map[string]bool{}
	for _, env := range in.Revocations {
		digest, powerless := judgeRevocation(in, requests, env)
		shown[digest] = shown[digest] || !powerless
	}
	for _, env := range left {
		digest, powerless := judgeRevocation(in, requests, env)
		if !powerless && !shown[digest] {
			return loggedDecisionError{digest, verify.ErrRevokedInLog}
		}
	}
	return nil
}

// judgeRevocation returns the request digest env names and whether the trust
// file proves that its signer may not revoke that request.
func judgeRevocation(in approval.Input, requests map[string]*evidence.Envelope, env *evidence.Envelope) (string, bool) {
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return "", false
	}
	var r approval.Revocation
	if err := st.DecodePredicate(&r); err != nil {
		return "", false
	}
	may, err := approval.MayRevoke(in.Trust, requests[r.RequestDigest], env)
	return r.RequestDigest, err == nil && !may && r.TrustDigest == in.TrustDigest
}

// decisionInput builds the Evaluate input of a verified bundle. Time is the
// earliest cosignature by a trusted witness, or zero without one; Evaluate
// accepts nothing at the zero time. checkDecisionSet compares it with the
// report's own evidence time.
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
	return approval.Input{
		Trust: doc, TrustDigest: digest, Time: ver.Checkpoint.EarliestTime(), Log: v,
		Requests: req, Approvals: appr, Revocations: rev, Consumptions: cons,
		ConsumptionTimes:   ver.ConsumptionTimes(),
		ApprovalIndexes:    ver.DecisionIndexes(approval.PredicateApproval),
		ConsumptionIndexes: ver.DecisionIndexes(approval.PredicateConsumption),
	}, nil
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
	dated, err := dateConsumptions(logDir, v, size, envs, idxs)
	if err != nil {
		return nil, err
	}
	in := approval.Input{
		Trust: doc, TrustDigest: digest, Time: when, Log: v,
		Requests: req, Approvals: appr, Revocations: rev, Consumptions: cons,
		ConsumptionTimes: dated.times, ApprovalIndexes: dated.approvals, ConsumptionIndexes: dated.consumptions,
	}
	if err := applyDecisions(&data, keys, in, warn); err != nil {
		return nil, err
	}
	a.Report = report.Render(data)
	a.ReportDigest = sha256Digest(a.Report)
	return &decisionSet{doc: doc, digest: digest, rawTrust: raws, envs: envs, indexes: idxs, older: dated.older, when: when, keys: keys, input: in}, nil
}

// datedDecisions says when and in which order decisions were logged.
type datedDecisions struct {
	older                   [][]byte    // per envelope, set for a dated consumption
	times                   []time.Time // per consumption
	approvals, consumptions []uint64    // log indexes
}

// dateConsumptions finds, for every consumption in envs, the first kept
// checkpoint of the log that holds it. A consumption without one is dated by
// the checkpoint of the new bundle.
func dateConsumptions(logDir string, v *evidence.Verifier, size uint64, envs []*evidence.Envelope, idxs []uint64) (datedDecisions, error) {
	var out datedDecisions
	if len(idxs) != len(envs) {
		return out, fmt.Errorf("%d log indexes for %d decisions", len(idxs), len(envs))
	}
	kept, err := evidence.WitnessedCheckpoints(logDir, v)
	if err != nil {
		return out, err
	}
	out.older = make([][]byte, len(envs))
	for i, env := range envs {
		idx := idxs[i]
		st, err := evidence.ParseStatement(env.Payload)
		if err != nil {
			return out, err
		}
		if st.PredicateType == approval.PredicateApproval {
			out.approvals = append(out.approvals, idx)
		}
		if st.PredicateType != approval.PredicateConsumption {
			continue
		}
		out.consumptions = append(out.consumptions, idx)
		var at time.Time
		for _, cp := range kept {
			if cp.Size > idx && cp.Size <= size {
				out.older[i], at = cp.Raw, cp.EarliestTime()
				break
			}
		}
		out.times = append(out.times, at)
	}
	return out, nil
}

// checkNewDecisions repeats the decisions of a new bundle at the time its
// checkpoint was cosigned. The report was rendered before that, so an
// acceptance can end in between; such a bundle must not be handed out.
func checkNewDecisions(d *decisionSet, ver *evidence.Verified, maxSkew time.Duration) error {
	at, err := verify.DecisionTime(ver, maxSkew)
	if err != nil {
		return err
	}
	in := d.input
	if in.Findings, err = findingRefs(d.keys); err != nil {
		return err
	}
	before, err := approval.Evaluate(in)
	if err != nil {
		return err
	}
	in.Time = at
	after, err := approval.Evaluate(in)
	if err != nil {
		return err
	}
	if len(before) != len(after) {
		return errors.New("the number of decisions changed")
	}
	// Every kind is compared, not only what the report shows: an action that
	// expires in between leaves the report text as it was (review-A0 R1-M1).
	for i := range before {
		if before[i].RequestDigest != after[i].RequestDigest || before[i].Status != after[i].Status {
			return fmt.Errorf("request %s was %s at the report time %s and is %s at the witness time %s; scan again",
				shortDigest(after[i].RequestDigest), before[i].Status, d.when.UTC().Format(time.RFC3339), after[i].Status, at.Format(time.RFC3339))
		}
	}
	return nil
}
