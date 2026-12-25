// Package evalset evaluates one CBOM against several policy bundles in one
// operator context and encodes the outcome as a single canonical artifact
// (docs/plan/F2.md, "Değerlendirme kümesi").
package evalset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	opaversion "github.com/open-policy-agent/opa/v1/version"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/jcs"
	"pqtrail/internal/policy"
)

// Version identifies the evaluation set format and the meaning of its
// content. The results depend on Go code as well as on the policy bundles
// (how a context applies to assets, how uses are merged, Mosca's inequality).
// ANY change of those semantics must bump Version, even if no member changes:
// otherwise valid older evidence fails to reproduce as if it had been altered.
//
//	v0.2: context member testCode; a rule wins over the test mark and its
//	      values count; test uses no longer count next to other uses; unknown
//	      curve names are no post-quantum markers.
const Version = "pqtrail-evaluations/v0.2"

// VersionProfile is the format of a set evaluated with a profile: it has the
// additional member profile. Sets without one keep Version, so that they still
// reproduce byte for byte.
const VersionProfile = "pqtrail-evaluations/v0.3"

// VersionAllAssets is the format of a set in which Mosca's inequality also
// applies to certificates, key material and protocols. A pack version asks for that in its data.json, so
// that sets of the older pack versions keep their format and still reproduce.
// The member profile is optional.
const VersionAllAssets = "pqtrail-evaluations/v0.4"

const versionPrefix = "pqtrail-evaluations/"

// MaxPolicies bounds the number of policies in one set.
const MaxPolicies = 16

// Errors of Parse, Run and Reproduce.
var (
	ErrMalformed = errors.New("evalset: malformed evaluation set")
	ErrPolicies  = errors.New("evalset: invalid policy selection")
	// ErrFormat: produced by another pqtrail version; not a sign of tampering.
	ErrFormat = errors.New("evalset: different evaluation format")
	// ErrEngine: produced with another policy engine version.
	ErrEngine   = errors.New("evalset: different engine version")
	ErrConflict = errors.New("evalset: protection need conflicts with the context file")
)

// Profile names the policy profile a set was evaluated with.
type Profile struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// LoadProfile loads the profile spec from root and returns what a set records
// about it and its policies, sorted like ParseRefs.
func LoadProfile(root, spec string) (*Profile, []policy.Ref, error) {
	p, err := policy.LoadProfile(root, spec)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, len(p.Refs))
	for i, r := range p.Refs {
		names[i] = r.String()
	}
	refs, err := ParseRefs(names)
	if err != nil {
		return nil, nil, fmt.Errorf("profile %s: %w", p.Name, err)
	}
	return &Profile{Name: p.Name, Version: p.Version, Digest: p.Digest}, refs, nil
}

// checkProfile fails unless p and refs are what the profile file says.
func checkProfile(root string, p *Profile, refs []policy.Ref) error {
	got, want, err := LoadProfile(root, p.Name+"@"+p.Version)
	if err != nil {
		return err
	}
	if got.Digest != p.Digest {
		return fmt.Errorf("profile %s@%s at %s has digest %s, but the evidence records %s", p.Name, p.Version, root, got.Digest, p.Digest)
	}
	if !slices.Equal(want, refs) {
		return fmt.Errorf("%w: profile %s@%s is %v, not %v", ErrPolicies, p.Name, p.Version, want, refs)
	}
	return nil
}

// Set is the evaluation.json artifact. Context is the canonical, complete
// context that was applied (defaults filled in), carried so that the bundle
// alone suffices to repeat the evaluation.
type Set struct {
	Version       string           `json:"version"`
	ContextDigest string           `json:"contextDigest"`
	Context       jsontext.Value   `json:"context"`
	Results       []*policy.Result `json:"results"`
	Profile       *Profile         `json:"profile,omitempty"`
}

// Input is everything an evaluation depends on besides the policy bundles.
type Input struct {
	BOM            []byte // JCS bytes
	BOMDigest      string
	Date           string           // YYYY-MM-DD
	ProtectionNeed string           // "" or "very-high"
	Context        *bomcontext.File // nil means bomcontext.Default()
	Profile        *Profile         // nil if the policies were named one by one
}

// Outcome is an evaluated set with its canonical bytes and digest.
type Outcome struct {
	Set    *Set
	JSON   []byte // JCS
	Digest string // "sha256:<hex>" of JSON
	BOM    *cbom.BOM
	Assets map[string]bomcontext.AssetContext
	// Analysis says how the context applied to BOM; Assets is its Assets.
	Analysis *bomcontext.Analysis
}

// ParseRefs parses policy references, rejects duplicates (also two versions
// of one policy) and sorts them by name.
func ParseRefs(refs []string) ([]policy.Ref, error) {
	if len(refs) == 0 || len(refs) > MaxPolicies {
		return nil, fmt.Errorf("%w: need 1..%d policies, got %d", ErrPolicies, MaxPolicies, len(refs))
	}
	out := make([]policy.Ref, 0, len(refs))
	seen := map[string]bool{}
	for _, s := range refs {
		r, err := policy.ParseRef(s)
		if err != nil {
			return nil, err
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("%w: policy %s given more than once", ErrPolicies, r.Name)
		}
		seen[r.Name] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// protectionNeed combines the explicit setting with the context's
// organization.protectionNeed. Policies know only "" and "very-high".
func protectionNeed(explicit string, f *bomcontext.File) (string, error) {
	org := ""
	if f != nil && f.Organization != nil {
		org = f.Organization.ProtectionNeed
	}
	if explicit != "" && org != "" && explicit != org {
		return "", fmt.Errorf("%w: %q and %q", ErrConflict, explicit, org)
	}
	if org == "very-high" {
		return org, nil
	}
	return explicit, nil
}

// Run evaluates in.BOM against every policy of refs, loaded from root.
func Run(ctx context.Context, root string, refs []policy.Ref, in Input) (*Outcome, error) {
	if len(refs) == 0 || len(refs) > MaxPolicies {
		return nil, fmt.Errorf("%w: need 1..%d policies, got %d", ErrPolicies, MaxPolicies, len(refs))
	}
	day, err := time.Parse(time.DateOnly, in.Date)
	if err != nil {
		return nil, fmt.Errorf("evalset: evaluation date %q is not YYYY-MM-DD", in.Date)
	}
	need, err := protectionNeed(in.ProtectionNeed, in.Context)
	if err != nil {
		return nil, err
	}
	b, err := cbom.Parse(in.BOM)
	if err != nil {
		return nil, err
	}
	canonCtx, err := bomcontext.Canonical(in.Context)
	if err != nil {
		return nil, err
	}
	ctxDigest := digest(canonCtx)
	bundles := make([]*policy.Bundle, len(refs))
	allAssets := false
	for i, r := range refs {
		if bundles[i], err = policy.Load(root, r); err != nil {
			return nil, err
		}
		allAssets = allAssets || bundles[i].MoscaAllAssets
	}
	analyze := bomcontext.Analyze
	if allAssets {
		analyze = bomcontext.AnalyzeAllAssets
	}
	analysis := analyze(in.Context, b, day.Year())
	params := policy.Params{
		ProtectionNeed: need,
		Context:        bomcontext.PolicyInput(in.Context, analysis.Assets),
		ContextDigest:  ctxDigest,
	}
	set := &Set{Version: Version, ContextDigest: ctxDigest, Context: canonCtx}
	if in.Profile != nil {
		sorted := slices.Clone(refs)
		slices.SortFunc(sorted, func(a, b policy.Ref) int { return strings.Compare(a.Name, b.Name) })
		if err := checkProfile(root, in.Profile, sorted); err != nil {
			return nil, err
		}
		set.Version, set.Profile = VersionProfile, in.Profile
	}
	if allAssets {
		set.Version = VersionAllAssets
	}
	for _, bundle := range bundles {
		res, err := policy.EvaluateWith(ctx, bundle, in.BOM, in.BOMDigest, in.Date, params)
		if err != nil {
			return nil, err
		}
		set.Results = append(set.Results, res)
	}
	sort.Slice(set.Results, func(i, j int) bool { return set.Results[i].Policy < set.Results[j].Policy })
	raw, err := set.canonical()
	if err != nil {
		return nil, err
	}
	// What was written must be what a verifier accepts.
	if _, err := Parse(raw); err != nil {
		return nil, fmt.Errorf("evalset: internal: %w", err)
	}
	return &Outcome{Set: set, JSON: raw, Digest: digest(raw), BOM: b, Assets: analysis.Assets, Analysis: analysis}, nil
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func (s *Set) canonical() ([]byte, error) {
	// policy.Result is encoded with encoding/json v1, like policy.ResultDigest.
	raw, err := stdjson.Marshal(struct {
		Version       string             `json:"version"`
		ContextDigest string             `json:"contextDigest"`
		Context       stdjson.RawMessage `json:"context"`
		Results       []*policy.Result   `json:"results"`
		Profile       *Profile           `json:"profile,omitempty"`
	}{s.Version, s.ContextDigest, stdjson.RawMessage(s.Context), s.Results, s.Profile})
	if err != nil {
		return nil, fmt.Errorf("evalset: marshal: %w", err)
	}
	return jcs.Canonicalize(raw)
}

func knownVersion(v string) bool {
	return v == Version || v == VersionProfile || v == VersionAllAssets
}

// Parse strictly decodes an evaluation set: canonical JSON, no unknown or
// duplicate members, results sorted by unique policy name, one date, engine,
// CBOM and protection need for all, and a context matching its digest.
func Parse(raw []byte) (*Set, error) {
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !bytes.Equal(canon, raw) {
		return nil, fmt.Errorf("%w: not in canonical form", ErrMalformed)
	}
	// The version decides how to read the rest, so it comes first.
	var head struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !knownVersion(head.Version) && strings.HasPrefix(head.Version, versionPrefix) {
		return nil, fmt.Errorf("%w: the evidence uses %q, this pqtrail %q; re-evaluate it with the pqtrail version that produced it. This does not mean that the evidence was altered", ErrFormat, head.Version, Version)
	}
	var s Set
	if err := json.Unmarshal(raw, &s, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !knownVersion(s.Version) {
		return nil, fmt.Errorf("%w: version %q, want %q", ErrMalformed, s.Version, Version)
	}
	if s.Version != VersionAllAssets && (s.Version == VersionProfile) != (s.Profile != nil) {
		return nil, fmt.Errorf("%w: a set of version %q has no profile, one of %q has one", ErrMalformed, Version, VersionProfile)
	}
	if p := s.Profile; p != nil && (p.Name == "" || p.Version == "" || !strings.HasPrefix(p.Digest, "sha256:") || len(p.Digest) != len("sha256:")+64) {
		return nil, fmt.Errorf("%w: incomplete profile", ErrMalformed)
	}
	if len(s.Results) == 0 || len(s.Results) > MaxPolicies {
		return nil, fmt.Errorf("%w: %d results", ErrMalformed, len(s.Results))
	}
	if got := digest(s.Context); got != s.ContextDigest {
		return nil, fmt.Errorf("%w: context hashes to %s, contextDigest is %s", ErrMalformed, got, s.ContextDigest)
	}
	f, err := s.ContextFile()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// The recorded context must state every value that applied.
	if full, err := bomcontext.Canonical(f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	} else if !bytes.Equal(full, s.Context) {
		return nil, fmt.Errorf("%w: context does not state all defaults", ErrMalformed)
	}
	for i, r := range s.Results {
		if r == nil {
			return nil, fmt.Errorf("%w: null result", ErrMalformed)
		}
		first := s.Results[0]
		if r.ContextDigest != s.ContextDigest || r.EvaluationDate != first.EvaluationDate || r.CBOMDigest != first.CBOMDigest ||
			r.Engine != first.Engine || r.EngineVersion != first.EngineVersion || r.ProtectionNeed != first.ProtectionNeed {
			return nil, fmt.Errorf("%w: result %q was not produced with the same inputs as the others", ErrMalformed, r.Policy)
		}
		if i > 0 && s.Results[i-1].Policy >= r.Policy {
			return nil, fmt.Errorf("%w: results not sorted by unique policy name", ErrMalformed)
		}
	}
	// A missing member decodes to its zero value; requiring the same bytes
	// back rejects that (found by FuzzParse).
	again, err := s.canonical()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !bytes.Equal(again, raw) {
		return nil, fmt.Errorf("%w: missing or superfluous members", ErrMalformed)
	}
	return &s, nil
}

// ContextFile returns the context the set was evaluated with.
func (s *Set) ContextFile() (*bomcontext.File, error) { return bomcontext.Parse(s.Context) }

// Refs returns the evaluated policies in set order.
func (s *Set) Refs() []policy.Ref {
	out := make([]policy.Ref, 0, len(s.Results))
	for _, r := range s.Results {
		out = append(out, policy.Ref{Name: r.Policy, Version: r.PolicyVersion})
	}
	return out
}

// Reproduce evaluates bom again with the policies, date, protection need and
// context recorded in s and returns an error unless the result is identical.
func (s *Set) Reproduce(ctx context.Context, root string, bom []byte, bomDigest string) (*Outcome, error) {
	f, err := s.ContextFile()
	if err != nil {
		return nil, err
	}
	first := s.Results[0]
	if first.Engine != policy.Engine || first.EngineVersion != opaversion.Version {
		return nil, fmt.Errorf("%w: the evidence was produced with %s %s, this pqtrail runs %s %s; re-evaluate it with the pqtrail version that produced it. This does not mean that the evidence was altered",
			ErrEngine, first.Engine, first.EngineVersion, policy.Engine, opaversion.Version)
	}
	if first.CBOMDigest != bomDigest {
		return nil, fmt.Errorf("evalset: results are about CBOM %s, not %s", first.CBOMDigest, bomDigest)
	}
	for i, r := range s.Refs() {
		b, err := policy.Load(root, r)
		if err != nil {
			return nil, err
		}
		if want := s.Results[i].PolicyDigest; b.Digest != want {
			return nil, fmt.Errorf("policy bundle %s at %s has digest %s, but the evidence records %s (policy content differs from the one evaluated)", r, root, b.Digest, want)
		}
	}
	out, err := Run(ctx, root, s.Refs(), Input{BOM: bom, BOMDigest: bomDigest, Date: first.EvaluationDate,
		ProtectionNeed: first.ProtectionNeed, Context: f, Profile: s.Profile})
	if err != nil {
		return nil, err
	}
	want, err := s.canonical()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(out.JSON, want) {
		return nil, fmt.Errorf("evalset: repeated evaluation has digest %s, the evidence has %s", out.Digest, digest(want))
	}
	return out, nil
}
