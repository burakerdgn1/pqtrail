package main

import (
	"errors"
	"fmt"

	json "encoding/json/v2"

	"pqtrail/internal/approval"
	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/policy"
)

// noTimeReason is the decision result when the witnessed package's report
// records no usable evidence time. Package integrity (ok) stays true; this is
// a separate field.
const noTimeReason = "geçersiz: kanıt zamanı yok"

// decisionResult is one approval.Evaluate outcome.
// Empty id, kind, and fingerprint stay in the JSON; a missing value does not drop the result.
type decisionResult struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Valid       bool   `json:"valid"`
	Reason      string `json:"reason"`
	// Note is set for a valid decision that accepts no finding of this package.
	Note string `json:"note,omitempty"`
}

type integrityBody struct {
	OK              bool                   `json:"ok"`
	Legacy          bool                   `json:"legacy"`
	Time            string                 `json:"time"`
	CBOM            string                 `json:"cbom"`
	Result          string                 `json:"result"`
	Report          string                 `json:"report"`
	Decisions       int                    `json:"decisions"`
	Statements      int                    `json:"statements"`
	Code            string                 `json:"code,omitempty"`
	DecisionResults []decisionResult       `json:"decisionResults"`
	Checks          []verify.Check         `json:"checks"`
	Inclusion       []verify.InclusionPath `json:"inclusion"`
	Witnesses       []verify.WitnessView   `json:"witnesses"`
	Warnings        []string               `json:"warnings"`
}

type errBody struct {
	OK        bool                   `json:"ok"`
	Code      string                 `json:"code"`
	Error     string                 `json:"error"`
	Checks    []verify.Check         `json:"checks"`
	Inclusion []verify.InclusionPath `json:"inclusion"`
}

type verifyRequest struct {
	Package     string   `json:"package"`
	Ed25519     string   `json:"ed25519"`
	MLDSA65     string   `json:"mldsa65"`
	Checkpoint  string   `json:"checkpoint"`
	Witnesses   []string `json:"witnesses"`
	TrustRoot   string   `json:"trustRoot"`
	AllowLegacy bool     `json:"allowLegacy"`
}

// annotate adds decision results to a successful integrity result.
// A hard approval.ErrBadSignature replaces the result with ok:false.
// VerifyJSON itself is unchanged and remains the integrity result.
func annotate(input, integrity []byte) []byte {
	var head struct {
		OK        bool `json:"ok"`
		Decisions int  `json:"decisions"`
	}
	if err := json.Unmarshal(integrity, &head); err != nil || !head.OK {
		return integrity
	}
	results := []decisionResult{}
	code := ""
	chainOK := false
	trustRoot := ""
	if head.Decisions > 0 {
		var err error
		results, code, err = decide(input)
		if err != nil {
			return rejectWithChecks(integrity, failureCode(err), err)
		}
		chainOK = true
		var in verifyRequest
		if json.Unmarshal(input, &in) == nil {
			trustRoot = in.TrustRoot
		}
	}
	return withResults(integrity, results, code, trustRoot, chainOK)
}

func decide(input []byte) ([]decisionResult, string, error) {
	var in verifyRequest
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, "", fmt.Errorf("%w: %w", verify.ErrMalformedBundle, err)
	}
	v, err := verify.VerifierFromPEM(in.Ed25519, in.MLDSA65, in.Checkpoint)
	if err != nil {
		return nil, "", err
	}
	verified, err := verify.OpenVerified(input)
	if err != nil {
		return nil, "", err
	}
	doc, digest, err := trustDocument(verified.Trust, in.TrustRoot, v)
	if err != nil {
		return nil, "", err
	}
	envs := make([]*verify.Envelope, len(verified.Decisions))
	for i := range verified.Decisions {
		envs[i] = verified.Decisions[i].Envelope
	}
	req, appr, rev, cons, err := splitDecisions(envs)
	if err != nil {
		return nil, "", err
	}
	// Quorum and authority are approval.Evaluate. Severity and deadline come
	// from the signed evaluation, not from the request.
	refs, err := findingRefs(verified)
	if err != nil {
		return nil, "", err
	}
	// The decision day is the earliest cosignature by a witness the request
	// trusts, or zero without one. When whenErr is set no decision is valid.
	when := verified.Checkpoint.EarliestTime()
	_, whenErr := verify.DecisionTime(verified, verify.DefaultMaxEvidenceSkew)
	outcomes, err := approval.Evaluate(approval.Input{
		Trust:        doc,
		TrustDigest:  digest,
		Time:         when,
		Log:          v,
		Findings:     refs,
		Requests:     req,
		Approvals:    appr,
		Revocations:  rev,
		Consumptions: cons,

		ConsumptionTimes:   verified.ConsumptionTimes(),
		ApprovalIndexes:    verified.DecisionIndexes(approval.PredicateApproval),
		ConsumptionIndexes: verified.DecisionIndexes(approval.PredicateConsumption),
	})
	if err != nil {
		return nil, "", err
	}
	return viewOutcomes(whenErr, outcomes)
}

func trustDocument(raws [][]byte, root string, v *verify.Verifier) (*trust.Document, string, error) {
	if err := trust.VerifyChain(raws, root); err != nil {
		return nil, "", err
	}
	env, err := verify.ParseEnvelope(raws[len(raws)-1])
	if err != nil {
		return nil, "", fmt.Errorf("%w: trust envelope: %w", trust.ErrMalformed, err)
	}
	if env.PayloadType != trust.PayloadType {
		return nil, "", fmt.Errorf("%w: trust payload type %s", trust.ErrMalformed, env.PayloadType)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, "", err
	}
	if doc.Log.Origin != v.Origin() {
		return nil, "", fmt.Errorf("%w: trust file is for log %s, this log is %s", trust.ErrMalformed, doc.Log.Origin, v.Origin())
	}
	bound := false
	for _, k := range doc.Log.VKeys {
		if k == v.CheckpointVerifierKey() {
			bound = true
			break
		}
	}
	if !bound {
		return nil, "", fmt.Errorf("%w: trust file does not name this log's checkpoint key", trust.ErrMalformed)
	}
	return doc, trust.Digest(env.Payload), nil
}

func splitDecisions(envs []*verify.Envelope) (req, appr, rev, cons []*verify.Envelope, err error) {
	for _, env := range envs {
		if env == nil {
			return nil, nil, nil, nil, fmt.Errorf("%w: nil decision", approval.ErrMalformed)
		}
		st, err := verify.ParseStatement(env.Payload)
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
			return nil, nil, nil, nil, fmt.Errorf("%w: predicate %s", approval.ErrMalformed, st.PredicateType)
		}
	}
	if len(req) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: no approval request", approval.ErrMalformed)
	}
	return req, appr, rev, cons, nil
}

// findingRefs is the CLI findingKeys list: severity and deadline from the
// signed evaluation, fingerprint from the CBOM asset and the rule content.
// A request's own severity is not an input. A fingerprint the evaluation
// does not contain stays unmatched inside Evaluate.
func findingRefs(v *verify.Verified) ([]approval.FindingRef, error) {
	evalRaw := v.Artifacts[verify.EntryEvaluation]
	cbomRaw := v.Artifacts[verify.EntryCBOM]
	if len(evalRaw) == 0 || len(cbomRaw) == 0 {
		return nil, fmt.Errorf("%w: decision set has no signed evaluation", approval.ErrMalformed)
	}
	bom, err := cbom.Parse(cbomRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: cbom: %w", approval.ErrMalformed, err)
	}
	var doc struct {
		Results []struct {
			Policy        string `json:"policy"`
			PolicyVersion string `json:"policyVersion"`
			PolicyDigest  string `json:"policyDigest"`
			Findings      []struct {
				RuleID   string `json:"ruleId"`
				Severity string `json:"severity"`
				Deadline string `json:"deadline"`
				AssetRef string `json:"assetRef"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(evalRaw, &doc); err != nil {
		return nil, fmt.Errorf("%w: evaluation: %w", approval.ErrMalformed, err)
	}
	versions := map[string]string{}
	for _, r := range doc.Results {
		if v, ok := versions[r.Policy]; ok && v != r.PolicyVersion {
			return nil, fmt.Errorf("%w: evaluation: two versions of policy %s", approval.ErrMalformed, r.Policy)
		}
		versions[r.Policy] = r.PolicyVersion
		files, err := policydata.Files(r.Policy, r.PolicyVersion)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", fingerprint.ErrPolicyContent, err)
		}
		if err := fingerprint.MatchPolicy(r.Policy, files, r.PolicyDigest); err != nil {
			return nil, err
		}
	}
	findings := make([]fingerprint.EvalFinding, 0)
	for _, r := range doc.Results {
		for _, f := range r.Findings {
			findings = append(findings, fingerprint.EvalFinding{
				Policy: r.Policy, RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, AssetRef: f.AssetRef,
			})
		}
	}
	keys, err := fingerprint.Keys(bom, findings, func(name string) (map[string][]byte, error) {
		return policydata.Files(name, versions[name])
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", approval.ErrMalformed, err)
	}
	seen := map[string]approval.FindingRef{}
	out := make([]approval.FindingRef, 0)
	for _, k := range keys {
		if k.Fingerprint == "" {
			continue
		}
		ref := approval.FindingRef{Fingerprint: k.Fingerprint, Severity: k.Severity, Deadline: k.Deadline}
		if prev, ok := seen[k.Fingerprint]; ok {
			if prev.Severity != ref.Severity || prev.Deadline != ref.Deadline {
				return nil, fmt.Errorf("%w: fingerprint %s has two severities or deadlines", approval.ErrMalformed, k.Fingerprint)
			}
			continue
		}
		seen[k.Fingerprint] = ref
		out = append(out, ref)
	}
	return out, nil
}

// timeReason is the text shown for a decision without a usable time.
func timeReason(err error) string {
	for _, s := range []error{verify.ErrDecisionNotWitnessed, verify.ErrEvidenceAfterWitness, verify.ErrEvidenceTooOld} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return noTimeReason
}

func viewOutcomes(whenErr error, outcomes []approval.Outcome) ([]decisionResult, string, error) {
	code := ""
	out := make([]decisionResult, 0, len(outcomes))
	for _, o := range outcomes {
		verdict := o.Verdict()
		item := decisionResult{
			ID: o.RequestDigest, Kind: o.Kind, Fingerprint: o.Fingerprint,
			Valid: false, Reason: string(verdict),
		}
		switch {
		case whenErr != nil || o.Status == approval.StatusNoTime:
			item.Reason = timeReason(whenErr)
		case verdict.Passes():
			item.Valid = true
			item.Reason = ""
			item.Note = verdict.Note()
		case o.Status == approval.StatusInsufficient:
			item.Reason = string(approval.StatusInsufficient)
			code = string(approval.StatusInsufficient)
		}
		out = append(out, item)
	}
	return out, code, nil
}

func withResults(integrity []byte, results []decisionResult, code, trustRoot string, chainOK bool) []byte {
	var body integrityBody
	if err := json.Unmarshal(integrity, &body); err != nil {
		return integrity
	}
	if results == nil {
		results = []decisionResult{}
	}
	// VerifyJSON counts decision envelopes. The annotated result counts
	// evaluated requests, and statements keeps the envelope count.
	body.Statements = body.Decisions
	body.Decisions = len(results)
	body.DecisionResults = results
	body.Code = code
	body.Checks = fillAnnotatedChecks(body.Checks, results, code, trustRoot, chainOK)
	raw, err := json.Marshal(body, json.Deterministic(true))
	if err != nil {
		return integrity
	}
	return append(raw, '\n')
}

func rejectWithChecks(integrity []byte, code string, err error) []byte {
	msg := code
	if err != nil && err.Error() != "" {
		msg = err.Error()
	}
	var body integrityBody
	_ = json.Unmarshal(integrity, &body)
	name := verify.CheckDecisionValidity
	if code == trust.ErrBadSignature.Error() || code == trust.ErrMissingSignature.Error() || code == trust.ErrWrongRoot.Error() || code == trust.ErrUnknownSigner.Error() || code == trust.ErrMalformed.Error() {
		name = verify.CheckTrustChain
	}
	checks := verify.SetCheck(body.Checks, name, verify.CheckFailed, bodyKey(body, name), code)
	raw, merr := json.Marshal(errBody{OK: false, Code: code, Error: msg, Checks: checks, Inclusion: body.Inclusion}, json.Deterministic(true))
	if merr != nil {
		raw = []byte(`{"code":"approval: bad signature","error":"approval: bad signature","ok":false}`)
	}
	return append(raw, '\n')
}

func bodyKey(body integrityBody, name string) string {
	for _, c := range body.Checks {
		if c.Name == name && c.KeyID != "" {
			return c.KeyID
		}
	}
	if name == verify.CheckTrustChain {
		for _, c := range body.Checks {
			if c.Name == verify.CheckTrustChain {
				return c.KeyID
			}
		}
	}
	return ""
}

func fillAnnotatedChecks(checks []verify.Check, results []decisionResult, code, trustKey string, chainOK bool) []verify.Check {
	if trustKey == "" {
		for _, c := range checks {
			if c.Name == verify.CheckTrustChain {
				trustKey = c.KeyID
			}
		}
	}
	if len(results) == 0 {
		checks = verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckUnchecked, "", "")
	} else {
		valid := true
		reason := ""
		for _, r := range results {
			if !r.Valid {
				valid = false
				if reason == "" {
					reason = r.Reason
				}
			}
		}
		keyID := decisionValidityKeyID(results)
		if valid {
			checks = verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckPassed, keyID, "")
		} else {
			if reason == "" {
				reason = code
			}
			checks = verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckFailed, keyID, reason)
		}
	}
	if chainOK {
		checks = verify.SetCheck(checks, verify.CheckTrustChain, verify.CheckPassed, trustKey, "")
	}
	return checks
}

func decisionValidityKeyID(results []decisionResult) string {
	for _, r := range results {
		if r.ID != "" {
			return r.ID
		}
	}
	return ""
}

func failureCode(err error) string {
	if err == nil {
		return approval.ErrMalformed.Error()
	}
	for _, s := range []error{
		approval.ErrBadSignature,
		fingerprint.ErrPolicyContent,
		approval.ErrMalformed,
		approval.ErrWindow,
		approval.ErrTrustMismatch,
		approval.ErrReplay,
		approval.ErrTwoConsumptions,
		approval.ErrConsumptionKind,
		approval.ErrParameters,
		approval.ErrUnapprovedConsumption,
		approval.ErrConsumptionNotWitnessed,
		approval.ErrDeadline,
		trust.ErrBadSignature,
		trust.ErrMissingSignature,
		trust.ErrWrongRoot,
		trust.ErrUnknownSigner,
		trust.ErrMissingPossession,
		trust.ErrMalformed,
		verify.ErrBadSignature,
		verify.ErrMalformedStatement,
		verify.ErrMalformedPredicate,
		verify.ErrMalformedBundle,
		verify.ErrDecisionNotWitnessed,
		verify.ErrEvidenceAfterWitness,
		verify.ErrEvidenceTooOld,
	} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return err.Error()
}
