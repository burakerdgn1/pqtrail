package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	opaversion "github.com/open-policy-agent/opa/v1/version"
)

// Engine is the value of Result.Engine.
const Engine = "opa"

// maxBOMBytes bounds the CBOM accepted by Evaluate.
const maxBOMBytes = 64 << 20

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Severities in decreasing urgency; the index is the sort rank.
var severityRank = map[string]int{
	"critical": 0,
	"high":     1,
	"medium":   2,
	"low":      3,
	"info":     4,
}

// Finding is one policy finding for one CBOM asset.
type Finding struct {
	RuleID    string     `json:"ruleId"`
	Severity  string     `json:"severity"`
	Deadline  string     `json:"deadline"`
	Message   string     `json:"message"`
	AssetRef  string     `json:"assetRef"`
	Source    Source     `json:"source"`
	Locations []Location `json:"locations"`
	// Criticality is the asset's criticality from the evaluation context
	// (docs/plan/F2.md): none, normal, high or critical; "" without context.
	Criticality string `json:"criticality,omitempty"`
}

// Source attributes a finding to a section of a normative document.
type Source struct {
	Document string `json:"document"`
	Version  string `json:"version"`
	Section  string `json:"section"`
	Page     string `json:"page"`
}

// Location is one occurrence of the asset in the scanned sources.
type Location struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
}

// Result is the outcome of evaluating one policy bundle against one CBOM.
type Result struct {
	Engine         string    `json:"engine"`
	EngineVersion  string    `json:"engineVersion"`
	Policy         string    `json:"policy"`
	PolicyVersion  string    `json:"policyVersion"`
	PolicyDigest   string    `json:"policyDigest"`
	EvaluationDate string    `json:"evaluationDate"`
	ProtectionNeed string    `json:"protectionNeed,omitempty"`
	ContextDigest  string    `json:"contextDigest,omitempty"`
	CBOMDigest     string    `json:"cbomDigest"`
	Findings       []Finding `json:"findings"`
}

// Evaluate runs the bundle against bomJCS (the JCS-canonical CBOM bytes whose
// digest is cbomDigest) at evaluationDate (YYYY-MM-DD, UTC). The evaluation
// is deterministic: same bundle, CBOM and date yield the same Result.
//
// cbomDigest must equal "sha256:"+hex(sha256(bomJCS)); this binds the result
// to the bytes that were actually evaluated.
func Evaluate(ctx context.Context, b *Bundle, bomJCS []byte, cbomDigest string, evaluationDate string) (*Result, error) {
	return EvaluateWith(ctx, b, bomJCS, cbomDigest, evaluationDate, Params{})
}

// Params are optional evaluation inputs. They are recorded in the Result so
// that a re-evaluation uses the same inputs.
type Params struct {
	// ProtectionNeed is "" (normal) or "very-high" (TR-02102-1 §2.1: move to
	// quantum-safe key agreement by the end of 2030).
	ProtectionNeed string
	// Context is the policy input's "context" object (docs/plan/F2.md);
	// ContextDigest identifies it and is recorded in the Result. Both empty
	// means no context (F1 behaviour).
	Context       map[string]any
	ContextDigest string
}

// EvaluateWith is Evaluate with optional parameters.
func EvaluateWith(ctx context.Context, b *Bundle, bomJCS []byte, cbomDigest string, evaluationDate string, p Params) (*Result, error) {
	if p.ProtectionNeed != "" && p.ProtectionNeed != "very-high" {
		return nil, fmt.Errorf("policy: invalid protection need %q (want \"\" or \"very-high\")", p.ProtectionNeed)
	}
	if b == nil || b.files == nil {
		return nil, errNotLoaded
	}
	if err := checkDate(evaluationDate); err != nil {
		return nil, err
	}
	if !digestRe.MatchString(cbomDigest) {
		return nil, fmt.Errorf("policy: invalid CBOM digest %q", cbomDigest)
	}
	if len(bomJCS) > maxBOMBytes {
		return nil, fmt.Errorf("policy: CBOM larger than %d bytes", maxBOMBytes)
	}
	sum := sha256.Sum256(bomJCS)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != cbomDigest {
		return nil, fmt.Errorf("policy: CBOM digest mismatch: bytes hash to %s, caller gave %s", got, cbomDigest)
	}

	bom, err := decodeJSONObject(bomJCS)
	if err != nil {
		return nil, fmt.Errorf("policy: CBOM: %w", err)
	}
	data, err := decodeJSONObject(b.files[dataFile])
	if err != nil {
		return nil, fmt.Errorf("policy %s: %s: %w", b.Ref, dataFile, err)
	}
	query := b.query

	opts := []func(*rego.Rego){
		rego.Query(query),
		rego.SetRegoVersion(ast.RegoV1),
		rego.Store(inmem.NewFromObject(data)),
		rego.Capabilities(deterministicCapabilities()),
		rego.StrictBuiltinErrors(true),
		rego.EnablePrintStatements(false),
	}
	modules := 0
	for _, p := range sortedKeys(b.files) {
		if !strings.HasSuffix(p, ".rego") || strings.HasSuffix(p, "_test.rego") {
			continue
		}
		opts = append(opts, rego.Module(p, string(b.files[p])))
		modules++
	}
	if modules == 0 {
		return nil, fmt.Errorf("policy %s: no Rego modules", b.Ref)
	}

	pq, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("policy %s: compile: %w", b.Ref, err)
	}
	input := map[string]any{"bom": bom, "evaluation_date": evaluationDate}
	if p.ProtectionNeed != "" {
		input["protection_need"] = p.ProtectionNeed
	}
	if (p.Context == nil) != (p.ContextDigest == "") {
		return nil, errors.New("policy: context and context digest must be given together")
	}
	if p.Context != nil {
		input["context"] = p.Context
	}
	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("policy %s: eval: %w", b.Ref, err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return nil, fmt.Errorf("policy %s: %s is undefined", b.Ref, query)
	}
	findings, err := convertFindings(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", b.Ref, err)
	}
	sortFindings(findings)

	return &Result{
		Engine:         Engine,
		EngineVersion:  opaversion.Version,
		Policy:         b.Ref.Name,
		PolicyVersion:  b.Ref.Version,
		PolicyDigest:   b.Digest,
		EvaluationDate: evaluationDate,
		ProtectionNeed: p.ProtectionNeed,
		ContextDigest:  p.ContextDigest,
		CBOMDigest:     cbomDigest,
		Findings:       findings,
	}, nil
}

// ResultDigest returns "sha256:"+hex(sha256(JCS(r))).
//
// r is marshalled with encoding/json (all keys are fixed ASCII struct tags)
// and re-encoded by canonicalJSON, which is RFC 8785 for the integer-only
// JSON a Result consists of.
// canonicalJSON delegates to internal/jcs.
func ResultDigest(r *Result) (string, error) {
	if r == nil {
		return "", errors.New("policy: nil result")
	}
	c := *r
	if c.Findings == nil {
		c.Findings = []Finding{}
	}
	raw, err := json.Marshal(&c)
	if err != nil {
		return "", fmt.Errorf("policy: marshal result: %w", err)
	}
	canon, err := canonicalJSON(raw)
	if err != nil {
		return "", fmt.Errorf("policy: canonicalize result: %w", err)
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func checkDate(s string) error {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil || t.Format(time.DateOnly) != s {
		return fmt.Errorf("policy: evaluation date %q is not YYYY-MM-DD", s)
	}
	return nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("trailing data after JSON object")
	}
	return m, nil
}

// deterministicCapabilities returns this OPA version's capabilities without
// nondeterministic built-ins (time.now_ns, rand.intn, http.send, ...), so a
// policy cannot make the result depend on anything but its inputs.
func deterministicCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	kept := caps.Builtins[:0]
	for _, bi := range caps.Builtins {
		if !bi.Nondeterministic {
			kept = append(kept, bi)
		}
	}
	caps.Builtins = kept
	caps.AllowNet = []string{}
	return caps
}

type regoFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Deadline string `json:"deadline"`
	Message  string `json:"message"`
	AssetRef string `json:"asset_ref"`
	Source   struct {
		Document string `json:"document"`
		Version  string `json:"version"`
		Section  string `json:"section"`
		Page     string `json:"page"`
	} `json:"source"`
	Locations []struct {
		Location string `json:"location"`
		Line     int    `json:"line"`
	} `json:"locations"`
	Criticality string `json:"criticality"`
}

var criticalities = map[string]bool{"": true, "none": true, "normal": true, "high": true, "critical": true}

var deadlineRe = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})?$`)

func convertFindings(v any) ([]Finding, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rfs []regoFinding
	if err := dec.Decode(&rfs); err != nil {
		return nil, fmt.Errorf("findings have unexpected shape: %w", err)
	}
	out := make([]Finding, 0, len(rfs))
	for _, rf := range rfs {
		if rf.RuleID == "" {
			return nil, errors.New("finding without rule_id")
		}
		if _, ok := severityRank[rf.Severity]; !ok {
			return nil, fmt.Errorf("finding %s: unknown severity %q", rf.RuleID, rf.Severity)
		}
		if !deadlineRe.MatchString(rf.Deadline) {
			return nil, fmt.Errorf("finding %s: invalid deadline %q", rf.RuleID, rf.Deadline)
		}
		if !criticalities[rf.Criticality] {
			return nil, fmt.Errorf("finding %s: unknown criticality %q", rf.RuleID, rf.Criticality)
		}
		f := Finding{
			Criticality: rf.Criticality,
			RuleID:      rf.RuleID,
			Severity:    rf.Severity,
			Deadline:    rf.Deadline,
			Message:     rf.Message,
			AssetRef:    rf.AssetRef,
			Source: Source{
				Document: rf.Source.Document,
				Version:  rf.Source.Version,
				Section:  rf.Source.Section,
				Page:     rf.Source.Page,
			},
			Locations: make([]Location, 0, len(rf.Locations)),
		}
		for _, l := range rf.Locations {
			f.Locations = append(f.Locations, Location(l))
		}
		sort.SliceStable(f.Locations, func(i, j int) bool {
			a, b := f.Locations[i], f.Locations[j]
			if a.Location != b.Location {
				return a.Location < b.Location
			}
			return a.Line < b.Line
		})
		out = append(out, f)
	}
	return out, nil
}

// sortFindings orders findings by (severity rank, deadline, rule id, asset
// ref) as required by contract S3, with message and source section as final
// tie-breakers so the order is total.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := severityRank[a.Severity], severityRank[b.Severity]; ra != rb {
			return ra < rb
		}
		if a.Deadline != b.Deadline {
			return a.Deadline < b.Deadline
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.AssetRef != b.AssetRef {
			return a.AssetRef < b.AssetRef
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Source.Section < b.Source.Section
	})
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
