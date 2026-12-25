package verify

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	json "encoding/json/v2"

	"github.com/transparency-dev/tessera/api/layout"
)

const (
	// PackageVersion is the pqtrail-package file version.
	PackageVersion  = "pqtrail-package/v0.1"
	maxPackageBytes = 128 << 20
	maxTiles        = 4096
	maxTileBytes    = 16 << 20
	maxInputBytes   = maxPackageBytes + (1 << 20)
)

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Tile is one log-relative file carried by a package.
type Tile struct {
	Path  string `json:"path"`
	Bytes []byte `json:"bytes"`
}

// Package is one pqtrail-package/v0.1 document.
// Public keys and the trust root are not fields of this file.
type Package struct {
	Version    string   `json:"version"`
	Bundle     string   `json:"bundle"`
	Checkpoint string   `json:"checkpoint"`
	Tiles      []Tile   `json:"tiles"`
	Trust      [][]byte `json:"trust"`
	Decisions  [][]byte `json:"decisions"`
}

type verifyInput struct {
	Package     string   `json:"package"`
	Ed25519     string   `json:"ed25519"`
	MLDSA65     string   `json:"mldsa65"`
	Checkpoint  string   `json:"checkpoint"`
	Witnesses   []string `json:"witnesses"`
	TrustRoot   string   `json:"trustRoot"`
	AllowLegacy bool     `json:"allowLegacy"`
}

type okResult struct {
	OK        bool            `json:"ok"`
	Legacy    bool            `json:"legacy"`
	Time      string          `json:"time"`
	CBOM      string          `json:"cbom"`
	Result    string          `json:"result"`
	Report    string          `json:"report"`
	Decisions int             `json:"decisions"`
	Checks    []Check         `json:"checks"`
	Inclusion []InclusionPath `json:"inclusion"`
	Witnesses []WitnessView   `json:"witnesses"`
	Warnings  []string        `json:"warnings"`
}

type errResult struct {
	OK        bool            `json:"ok"`
	Code      string          `json:"code"`
	Error     string          `json:"error"`
	Checks    []Check         `json:"checks"`
	Inclusion []InclusionPath `json:"inclusion"`
}

// BuildPackage returns the canonical package file, including the trailing newline.
func BuildPackage(bundle, checkpoint []byte, tiles []Tile, trust, decisions [][]byte) ([]byte, error) {
	if trust == nil {
		trust = [][]byte{}
	}
	if decisions == nil {
		decisions = [][]byte{}
	}
	copied := make([]Tile, len(tiles))
	for i, t := range tiles {
		copied[i] = Tile{Path: t.Path, Bytes: bytes.Clone(t.Bytes)}
	}
	slices.SortFunc(copied, func(a, b Tile) int { return cmp.Compare(a.Path, b.Path) })
	p := Package{
		Version:    PackageVersion,
		Bundle:     string(bundle),
		Checkpoint: string(checkpoint),
		Tiles:      copied,
		Trust:      trust,
		Decisions:  decisions,
	}
	return p.Marshal()
}

// Marshal returns the canonical package encoding.
func (p *Package) Marshal() ([]byte, error) {
	if p.Tiles == nil {
		p.Tiles = []Tile{}
	}
	if p.Trust == nil {
		p.Trust = [][]byte{}
	}
	if p.Decisions == nil {
		p.Decisions = [][]byte{}
	}
	out, err := json.Marshal(p, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	return append(out, '\n'), nil
}

// ParsePackage strictly parses a package file. The input must be the canonical encoding.
func ParsePackage(data []byte) (*Package, error) {
	if len(data) == 0 || len(data) > maxPackageBytes {
		return nil, fmt.Errorf("%w: package size", ErrTooLarge)
	}
	var p Package
	if err := json.Unmarshal(data, &p, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	canon, err := p.Marshal()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, data) {
		return nil, fmt.Errorf("%w: package is not in canonical encoding", ErrNonCanonicalBundle)
	}
	return &p, nil
}

func (p *Package) validate() error {
	if p.Version != PackageVersion {
		return fmt.Errorf("%w: version %q, want %q", ErrMalformedBundle, p.Version, PackageVersion)
	}
	if p.Bundle == "" || p.Checkpoint == "" {
		return fmt.Errorf("%w: package is missing bundle or checkpoint", ErrMalformedBundle)
	}
	if p.Tiles == nil || p.Trust == nil || p.Decisions == nil {
		return fmt.Errorf("%w: package arrays must be present", ErrMalformedBundle)
	}
	if len(p.Tiles) > maxTiles {
		return fmt.Errorf("%w: too many tiles", ErrTooLarge)
	}
	seen := map[string]bool{}
	for _, t := range p.Tiles {
		if !validTilePath(t.Path) || seen[t.Path] {
			return fmt.Errorf("%w: tile path %q", ErrMalformedBundle, t.Path)
		}
		seen[t.Path] = true
		if len(t.Bytes) == 0 || len(t.Bytes) > maxTileBytes {
			return fmt.Errorf("%w: tile %q size", ErrTooLarge, t.Path)
		}
	}
	if len(p.Trust) > maxTrustEnvelopes || len(p.Decisions) > maxDecisionEntries {
		return fmt.Errorf("%w: too many trust or decision blobs", ErrTooLarge)
	}
	return nil
}

func validTilePath(p string) bool {
	if p == "" || p == layout.CheckpointPath || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return false
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") || strings.Contains(p, ":") {
		return false
	}
	return true
}

// VerifyJSON verifies one JSON request and returns one JSON result.
// It reads no clock, no network and no directories. Tiles come only from the package.
// Trusted keys come only from the request, never from the package.
func VerifyJSON(input []byte) (out []byte) {
	defer func() {
		if rec := recover(); rec != nil {
			out = fail(fmt.Errorf("%w: panic", ErrMalformedBundle))
		}
	}()
	got := inspectJSON(input)
	if got.err != nil {
		return failInspect(got)
	}
	res, err := marshalOK(got)
	if err != nil {
		return fail(err)
	}
	return res
}

// mayBeConsumed reports a request that is not clearly a risk acceptance: only
// an action can be consumed.
func mayBeConsumed(d VerifiedEntry) bool {
	if d.Statement == nil || d.Statement.PredicateType != PredicateApprovalRequest {
		return false
	}
	var p struct {
		Kind string `json:"kind"`
	}
	return d.Statement.DecodePredicate(&p) != nil || p.Kind != "risk-acceptance"
}

func marshalOK(got inspected) ([]byte, error) {
	verified := got.verified
	when := ""
	if !verified.Time.IsZero() {
		when = verified.Time.UTC().Format(time.RFC3339)
	}
	checks := got.checks
	if checks == nil {
		checks = blankChecks()
	}
	inclusion := got.inclusion
	if inclusion == nil {
		inclusion = []InclusionPath{}
	}
	witnesses := got.witnesses
	if witnesses == nil {
		witnesses = []WitnessView{}
	}
	warnings := []string{}
	if len(verified.Decisions) > 0 {
		// A package holds only the tiles its proofs need.
		warnings = append(warnings, WarnRevocationNotChecked)
	}
	if slices.ContainsFunc(verified.Decisions, mayBeConsumed) {
		warnings = append(warnings, WarnConsumptionNotChecked)
	}
	warnings = append(warnings, consumptionWarnings(verified.Decisions)...)
	raw, err := json.Marshal(okResult{
		OK:        true,
		Legacy:    verified.Legacy,
		Time:      when,
		CBOM:      verified.CBOMDigest,
		Result:    verified.ResultDigest,
		Report:    verified.ReportDigest,
		Decisions: len(verified.Decisions),
		Checks:    checks,
		Inclusion: inclusion,
		Witnesses: witnesses,
		Warnings:  warnings,
	}, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	return append(raw, '\n'), nil
}

// OpenVerified runs the same checks as VerifyJSON and returns the verified
// bundle. VerifyJSON remains the package-integrity JSON result.
func OpenVerified(input []byte) (*Verified, error) {
	return openVerified(input)
}

func openVerified(input []byte) (*Verified, error) {
	if len(input) == 0 || len(input) > maxInputBytes {
		return nil, fmt.Errorf("%w: input size", ErrTooLarge)
	}
	var in verifyInput
	if err := json.Unmarshal(input, &in, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	if in.TrustRoot != "" && !digestRE.MatchString(in.TrustRoot) {
		return nil, fmt.Errorf("%w: trustRoot", ErrMalformedBundle)
	}
	pkg, err := ParsePackage([]byte(in.Package))
	if err != nil {
		return nil, err
	}
	b, err := ParseBundle([]byte(pkg.Bundle))
	if err != nil {
		return nil, err
	}
	if err := matchPackageSide(pkg, b); err != nil {
		return nil, err
	}
	if err := checkTrustRoot(b.Version, in.TrustRoot, pkg.Trust); err != nil {
		return nil, err
	}
	v, err := VerifierFromPEM(in.Ed25519, in.MLDSA65, in.Checkpoint)
	if err != nil {
		return nil, err
	}
	for _, w := range in.Witnesses {
		v, err = v.WithWitness(w)
		if err != nil {
			return nil, err
		}
	}
	if in.AllowLegacy {
		v = v.AllowLegacy()
	}
	f := packageFetcher{pkg: pkg, read: map[string]bool{}}
	verified, err := Verify(context.Background(), []byte(pkg.Bundle), f, v)
	if err != nil {
		return nil, err
	}
	if err := f.unread(); err != nil {
		return nil, err
	}
	return verified, nil
}

func matchPackageSide(pkg *Package, b *Bundle) error {
	if !decisionVersion(b.Version) {
		if len(pkg.Trust) != 0 || len(pkg.Decisions) != 0 {
			return fmt.Errorf("%w: trust and decisions must be empty", ErrMalformedBundle)
		}
		return nil
	}
	if len(pkg.Trust) != len(b.Trust) {
		return fmt.Errorf("%w: trust count", ErrMalformedBundle)
	}
	for i := range b.Trust {
		if !bytes.Equal(pkg.Trust[i], b.Trust[i]) {
			return fmt.Errorf("%w: trust envelope %d", ErrMalformedBundle, i)
		}
	}
	n := 0
	for i := range b.Entries {
		e := &b.Entries[i]
		if !decisionEntry(b.Version, e.Name) {
			continue
		}
		if n >= len(pkg.Decisions) {
			return fmt.Errorf("%w: decision count", ErrMalformedBundle)
		}
		raw, err := e.Envelope.Marshal()
		if err != nil || !bytes.Equal(raw, pkg.Decisions[n]) {
			return fmt.Errorf("%w: decision %d", ErrMalformedBundle, n)
		}
		n++
	}
	if n != len(pkg.Decisions) {
		return fmt.Errorf("%w: decision count", ErrMalformedBundle)
	}
	return nil
}

type packageFetcher struct {
	pkg  *Package
	read map[string]bool
}

func (p packageFetcher) Read(_ context.Context, path string) ([]byte, error) {
	if path == layout.CheckpointPath {
		return []byte(p.pkg.Checkpoint), nil
	}
	for i := range p.pkg.Tiles {
		if p.pkg.Tiles[i].Path == path {
			if p.read != nil {
				p.read[path] = true
			}
			return p.pkg.Tiles[i].Bytes, nil
		}
	}
	return nil, os.ErrNotExist
}

// unread rejects a tile the verifier never fetched. Those bytes would
// otherwise stay in the package while ok stays true.
func (p packageFetcher) unread() error {
	for _, t := range p.pkg.Tiles {
		if !p.read[t.Path] {
			return fmt.Errorf("%w: unread tile %q", ErrMalformedBundle, t.Path)
		}
	}
	return nil
}

func fail(err error) []byte {
	return failInspect(inspected{checks: blankChecks(), inclusion: []InclusionPath{}, err: err})
}

func failInspect(got inspected) []byte {
	err := got.err
	msg := ErrMalformedBundle.Error()
	if err != nil && err.Error() != "" {
		msg = err.Error()
	}
	checks := got.checks
	if checks == nil {
		checks = blankChecks()
	}
	inclusion := got.inclusion
	if inclusion == nil {
		inclusion = []InclusionPath{}
	}
	raw, merr := json.Marshal(errResult{OK: false, Code: errorCode(err), Error: msg, Checks: checks, Inclusion: inclusion}, json.Deterministic(true))
	if merr != nil {
		raw = []byte(`{"checks":[],"code":"evidence: malformed bundle","error":"evidence: malformed bundle","inclusion":[],"ok":false}`)
	}
	return append(raw, '\n')
}
