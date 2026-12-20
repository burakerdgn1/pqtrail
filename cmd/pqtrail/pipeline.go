package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/evalset"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/policy"
	"pqtrail/internal/report"
	"pqtrail/internal/roadmap"
)

// scanTimeout bounds the external JS/TS scanner (threat model S1).
const scanTimeout = 10 * time.Minute

// maxScannerOutput bounds the scanner's stdout (same limit as cbom.Parse).
const maxScannerOutput = cbom.MaxSize

// Artifacts are the outputs of one scan, as canonical bytes.
type Artifacts struct {
	Target       string
	Commit       string // git HEAD of the target, or "" if not a git repo
	CBOM         []byte // JCS
	CBOMDigest   string
	Eval         *evalset.Outcome
	Roadmap      *roadmap.Roadmap
	RoadmapJSON  []byte // JCS
	Report       []byte
	ReportDigest string
}

type scanConfig struct {
	repo           string
	policies       []policy.Ref
	profile        *evalset.Profile // nil unless --profile selected the policies
	policyRoot     string
	scanner        string
	date           string
	dateOverridden bool
	protectionNeed string
	context        *bomcontext.File // nil = defaults
	includeGen     bool
	warn           io.Writer // warnings of Produce; nil = os.Stderr
	sources        sourceSet
}

// locateScanner finds scanners/jsts/dist/cli.js: $PQTRAIL_SCANNER_JSTS or
// next to the executable (../scanners/jsts/dist/cli.js). It never falls back
// to the working directory: a scanned repo could ship its own "scanner"
// (review-F1 Y2). "" means not found.
func locateScanner() string {
	if p := os.Getenv("PQTRAIL_SCANNER_JSTS"); p != "" {
		return p
	}
	rel := filepath.Join("scanners", "jsts", "dist", "cli.js")
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			for _, base := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
				if p := filepath.Join(base, rel); fileExists(p) {
					return p
				}
			}
		}
	}
	return ""
}

// locatePolicyRoot finds the policy/ directory in the same way ("" = not found).
func locatePolicyRoot() string {
	if p := os.Getenv("PQTRAIL_POLICY_ROOT"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			for _, base := range []string{filepath.Dir(exe), filepath.Dir(filepath.Dir(exe))} {
				if p := filepath.Join(base, "policy"); fileExists(p) {
					return p
				}
			}
		}
	}
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// gitState returns the target's HEAD commit (see readGitHead). Whether the
// work tree differs from HEAD is not determined: that would need git, which
// pqtrail does not run on an untrusted target. The report says so.
func gitState(repo string) string {
	c, err := readGitHead(repo)
	if err != nil {
		return ""
	}
	return c
}

// limitedBuffer is an io.Writer that fails once more than max bytes arrive.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

var errOutputTooLarge = errors.New("scanner output exceeds limit")

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		return 0, errOutputTooLarge
	}
	return l.buf.Write(p)
}

func runScanner(ctx context.Context, cfg scanConfig) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	args := []string{cfg.scanner, "scan", cfg.repo}
	if cfg.includeGen {
		args = append(args, "--include-generated")
	}
	cmd := exec.CommandContext(ctx, "node", args...) // #nosec G204 -- fixed program, arguments are paths
	stdout := &limitedBuffer{max: maxScannerOutput}
	var stderr bytes.Buffer
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 2000 {
			msg = msg[:2000] + "…"
		}
		return nil, fmt.Errorf("js/ts scanner failed: %w: %s", err, msg)
	}
	return stdout.buf.Bytes(), nil
}

// BuildCBOM validates, parses and normalises raw scanner output and returns
// the canonical bytes and digest.
func BuildCBOM(raw []byte) (*cbom.BOM, []byte, string, error) {
	if err := cbom.Validate(raw); err != nil {
		return nil, nil, "", fmt.Errorf("scanner output is not a valid CycloneDX 1.7 BOM: %w", err)
	}
	b, err := cbom.Parse(raw)
	if err != nil {
		return nil, nil, "", err
	}
	if err := cbom.Normalize(b); err != nil {
		return nil, nil, "", err
	}
	canon, err := cbom.Marshal(b)
	if err != nil {
		return nil, nil, "", err
	}
	// The normalised document must still satisfy the schema.
	if err := cbom.Validate(canon); err != nil {
		return nil, nil, "", fmt.Errorf("normalised CBOM invalid: %w", err)
	}
	d, err := cbom.Digest(b)
	if err != nil {
		return nil, nil, "", err
	}
	return b, canon, d, nil
}

func reportData(a *Artifacts, cfg scanConfig) report.Data {
	b, first := a.Eval.BOM, a.Eval.Set.Results[0]
	from := scanned(b)
	d := report.Data{
		Target: a.Target, Commit: a.Commit, ScannerVersion: scannerVersion(b),
		CBOMDigest: a.CBOMDigest,
		Engine:     first.Engine, EngineVersion: first.EngineVersion,
		EvaluationDate: first.EvaluationDate, DateOverridden: cfg.dateOverridden,
		ContextDigest: a.Eval.Set.ContextDigest, ResultDigest: a.Eval.Digest,
		Context: a.Eval.Analysis, ContextGiven: cfg.context != nil,
	}
	if p := a.Eval.Set.Profile; p != nil {
		d.Profile = &report.Policy{Name: p.Name, Version: p.Version, Digest: p.Digest}
	}
	for _, r := range a.Eval.Set.Results {
		d.Policies = append(d.Policies, report.Policy{Name: r.Policy, Version: r.PolicyVersion, Digest: r.PolicyDigest})
	}
	if a.Commit == "" {
		d.Commit = "not a git repository"
		if !from[sourceJSTS] {
			d.Commit = "no source repository"
		}
	}
	names := map[string]string{}
	for _, c := range cbom.CryptoAssets(b) {
		names[c.BOMRef] = c.Name
		asset := report.Asset{Ref: c.BOMRef, Name: c.Name, Resolved: c.Prop(cbom.PropResolution) != "unresolved", API: c.Prop(cbom.PropAPI)}
		if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
			asset.Primitive = c.CryptoProperties.AlgorithmProperties.Primitive
		}
		if c.Evidence != nil {
			marks := bomcontext.TestMarks(&c)
			for i, o := range c.Evidence.Occurrences {
				line := 0
				if o.Line != nil {
					line = *o.Line
				}
				api, _, _ := strings.Cut(o.AdditionalContext, " ")
				asset.Locations = append(asset.Locations, report.Location{File: o.Location, Line: line, API: api, Test: marks[i]})
			}
		}
		d.Assets = append(d.Assets, asset)
	}
	sort.SliceStable(d.Assets, func(i, j int) bool { return d.Assets[i].Name < d.Assets[j].Name })
	marked := bomcontext.MarkedSites(b)
	for _, r := range a.Eval.Set.Results {
		for _, f := range r.Findings {
			rf := report.Finding{RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, Message: f.Message,
				AssetRef: f.AssetRef, AssetName: names[f.AssetRef], Source: citation(f.Source), Criticality: f.Criticality}
			if rf.AssetName == "" {
				rf.AssetName = f.AssetRef
			}
			for _, l := range f.Locations {
				rf.Locations = append(rf.Locations, report.Location{File: l.Location, Line: l.Line,
					Test: marked[bomcontext.Site{AssetRef: f.AssetRef, Location: l.Location, Line: l.Line}]})
			}
			d.Findings = append(d.Findings, rf)
		}
	}
	d.Limits = limits(from)
	d.Coverage = coverage(b)
	var warnings []string
	if w := unreadLayers(b); w != "" {
		warnings = append(warnings, "WARNING: "+w+".")
	}
	for _, w := range unsafeAPIWarnings(b) {
		warnings = append(warnings, "WARNING: "+w+".")
	}
	if len(warnings) > 0 {
		d.Coverage = append(warnings, d.Coverage...)
	}
	d.Roadmap = roadmap.Section(a.Roadmap)
	if cfg.context == nil {
		d.Limits = append(d.Limits, "No context file was given: criticality, data shelf life and migration time are defaults, not statements about this system. "+
			"Exception: the criticality none of uses treated as test code was derived from their path, see \"Test code by path\".")
	}
	if first.ProtectionNeed != "" {
		d.Limits = append(d.Limits, "Evaluated with protection need: "+first.ProtectionNeed+".")
	}
	return d
}

func citation(s policy.Source) string {
	parts := []string{strings.TrimSpace(s.Document + " " + s.Version)}
	if s.Section != "" {
		parts = append(parts, "§"+s.Section)
	}
	if s.Page != "" {
		parts = append(parts, "p. "+s.Page)
	}
	return strings.Join(parts, ", ")
}

func scannerVersion(b *cbom.BOM) string {
	scans, err := cbom.Scans(b)
	if err != nil || len(scans) == 0 {
		return "unknown"
	}
	var out []string
	for _, t := range scans {
		out = append(out, strings.TrimSpace(t.Tool+" "+t.Version))
	}
	return strings.Join(out, ", ")
}

// Produce runs sources → one CBOM → policy → report.
func Produce(ctx context.Context, cfg scanConfig) (*Artifacts, error) {
	if cfg.repo != "" {
		abs, err := filepath.Abs(cfg.repo)
		if err != nil {
			return nil, err
		}
		if st, err := os.Stat(abs); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("target %q is not a directory", cfg.repo)
		}
		cfg.repo = abs
		if cfg.scanner == "" || !fileExists(cfg.scanner) {
			return nil, errors.New("js/ts scanner not found next to the pqtrail binary (make build) and PQTRAIL_SCANNER_JSTS not set")
		}
	} else if cfg.sources.empty() {
		return nil, errors.New("nothing to scan")
	}
	if cfg.policyRoot == "" {
		return nil, errors.New("policy directory not found next to the pqtrail binary; pass --policy-root or set PQTRAIL_POLICY_ROOT")
	}
	// Neither the scanner nor the policy may come from the target (review-F1 Y2).
	if cfg.repo != "" {
		for what, p := range map[string]string{"js/ts scanner": cfg.scanner, "policy root": cfg.policyRoot} {
			ap, err := realAbs(p)
			if err != nil {
				return nil, err
			}
			if inside(ap, cfg.repo) {
				return nil, fmt.Errorf("%s %s is inside the scanned repository; refusing to run code or policy supplied by the target", what, p)
			}
		}
	}
	_, canon, digest, err := inventory(ctx, cfg)
	if err != nil {
		return nil, err
	}
	a := &Artifacts{Target: cfg.sources.name()}
	if cfg.repo != "" {
		a.Target, a.Commit = filepath.Base(cfg.repo), gitState(cfg.repo)
	}
	if !printable(a.Target) {
		return nil, fmt.Errorf("the target name %q contains control or invisible characters; it would become part of the signed evidence", a.Target)
	}
	first, err := evaluate(ctx, cfg, canon, digest)
	if err != nil {
		return nil, err
	}
	packs, err := policyPacks(cfg.policyRoot, cfg.policies)
	if err != nil {
		return nil, err
	}
	if err := fingerprint.Stamp(first.BOM, evalFindings(first), packs); err != nil {
		return nil, err
	}
	canon, digest, err = publishCBOM(first.BOM)
	if err != nil {
		return nil, err
	}
	second, err := evaluate(ctx, cfg, canon, digest)
	if err != nil {
		return nil, err
	}
	if err := sameFindingSet(first.Set, second.Set); err != nil {
		return nil, err
	}
	a.CBOM, a.CBOMDigest, a.Eval = canon, digest, second
	warn := cfg.warn
	if warn == nil {
		warn = os.Stderr
	}
	warnUnmatchedRules(warn, a.Eval.Analysis)
	if w := unreadLayers(a.Eval.BOM); w != "" {
		fmt.Fprintf(warn, "warning: %s\n", w)
	}
	for _, w := range unsafeAPIWarnings(a.Eval.BOM) {
		fmt.Fprintf(warn, "warning: %s\n", w)
	}
	a.Roadmap, err = roadmap.Build(a.Eval.BOM, a.Eval.Set.Results, a.Eval.Assets, cfg.date)
	if err != nil {
		return nil, err
	}
	if a.RoadmapJSON, err = roadmap.JSON(a.Roadmap); err != nil {
		return nil, err
	}
	a.Report = report.Render(reportData(a, cfg))
	a.ReportDigest = sha256Digest(a.Report)
	return a, nil
}

func evaluate(ctx context.Context, cfg scanConfig, canon []byte, digest string) (*evalset.Outcome, error) {
	return evalset.Run(ctx, cfg.policyRoot, cfg.policies, evalset.Input{
		BOM: canon, BOMDigest: digest, Date: cfg.date,
		ProtectionNeed: cfg.protectionNeed, Context: cfg.context, Profile: cfg.profile,
	})
}

// policyPacks loads each selected bundle and keys its files "<policy>/<filename>",
// the map fingerprint.ContentHash uses for a finding fingerprint.
func policyPacks(root string, refs []policy.Ref) (map[string]map[string][]byte, error) {
	out := make(map[string]map[string][]byte, len(refs))
	for _, ref := range refs {
		b, err := policy.Load(root, ref)
		if err != nil {
			return nil, err
		}
		files := b.Files()
		keyed := make(map[string][]byte, len(files))
		prefix := ref.Name + "/"
		for name, body := range files {
			keyed[prefix+name] = body
		}
		out[ref.Name] = keyed
	}
	return out, nil
}

func evalFindings(out *evalset.Outcome) []fingerprint.EvalFinding {
	if out == nil || out.Set == nil {
		return nil
	}
	var findings []fingerprint.EvalFinding
	for _, r := range out.Set.Results {
		if r == nil {
			continue
		}
		for _, f := range r.Findings {
			findings = append(findings, fingerprint.EvalFinding{
				Policy: r.Policy, RuleID: f.RuleID, Severity: f.Severity, Deadline: f.Deadline, AssetRef: f.AssetRef,
			})
		}
	}
	return findings
}

// publishCBOM canonicalises a stamped BOM. The bytes are what the second
// evaluation and the published artifact use.
func publishCBOM(b *cbom.BOM) ([]byte, string, error) {
	if err := cbom.Normalize(b); err != nil {
		return nil, "", err
	}
	canon, err := cbom.Marshal(b)
	if err != nil {
		return nil, "", err
	}
	if err := cbom.Validate(canon); err != nil {
		return nil, "", fmt.Errorf("stamped CBOM invalid: %w", err)
	}
	d, err := cbom.Digest(b)
	if err != nil {
		return nil, "", err
	}
	return canon, d, nil
}

type findingID struct {
	rule, asset, severity, deadline string
}

func findingCounts(s *evalset.Set) map[findingID]int {
	m := map[findingID]int{}
	if s == nil {
		return m
	}
	for _, r := range s.Results {
		if r == nil {
			continue
		}
		for _, f := range r.Findings {
			m[findingID{f.RuleID, f.AssetRef, f.Severity, f.Deadline}]++
		}
	}
	return m
}

func sameFindingSet(before, after *evalset.Set) error {
	a, b := findingCounts(before), findingCounts(after)
	if maps.Equal(a, b) {
		return nil
	}
	seen := map[findingID]struct{}{}
	for id := range a {
		seen[id] = struct{}{}
	}
	for id := range b {
		seen[id] = struct{}{}
	}
	ids := make([]findingID, 0, len(seen))
	for id := range seen {
		if a[id] != b[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		return cmp.Or(
			cmp.Compare(ids[i].rule, ids[j].rule),
			cmp.Compare(ids[i].asset, ids[j].asset),
			cmp.Compare(ids[i].severity, ids[j].severity),
			cmp.Compare(ids[i].deadline, ids[j].deadline),
		) < 0
	})
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("%s %s %s %q: %d -> %d", id.rule, id.asset, id.severity, id.deadline, a[id], b[id])
	}
	return fmt.Errorf("stamped CBOM changed the finding set: %s", strings.Join(parts, "; "))
}

// inventory runs every source and merges the results into one CBOM.
func inventory(ctx context.Context, cfg scanConfig) (*cbom.BOM, []byte, string, error) {
	var boms []*cbom.BOM
	if cfg.repo != "" {
		raw, err := runScanner(ctx, cfg)
		if err != nil {
			return nil, nil, "", err
		}
		b, _, _, err := BuildCBOM(raw)
		if err != nil {
			return nil, nil, "", err
		}
		for i := range b.Components {
			if c := &b.Components[i]; c.Type == cbom.TypeCryptoAsset {
				c.SetProp(cbom.PropSource, sourceJSTS)
			}
		}
		boms = append(boms, b)
	}
	more, err := cfg.sources.collect(ctx, cfg.repo)
	if err != nil {
		return nil, nil, "", err
	}
	boms = append(boms, more...)
	b := boms[0]
	if len(boms) > 1 {
		if b, err = cbom.Merge(boms...); err != nil {
			return nil, nil, "", err
		}
	}
	raw, err := cbom.Marshal(b)
	if err != nil {
		return nil, nil, "", err
	}
	return BuildCBOM(raw)
}

// maxRuleWarnings bounds the warnings about context rules without effect.
const maxRuleWarnings = 20

// warnUnmatchedRules tells the operator about rules that match no use: a
// misspelt glob would otherwise leave an asset at the default criticality.
func warnUnmatchedRules(w io.Writer, a *bomcontext.Analysis) {
	idx := a.UnmatchedRules()
	for i, r := range idx {
		if i == maxRuleWarnings {
			fmt.Fprintf(w, "warning: %d more context rules match no cryptographic use; the report has the counts\n", len(idx)-i)
			return
		}
		fmt.Fprintf(w, "warning: context rule %d (glob %+q) matches no cryptographic use in the target; it has no effect (globs are case-sensitive paths from the repository root, \"dir/**\" for a directory)\n",
			r+1, a.File.Rules[r].Glob)
	}
}

// severityCounts counts findings by severity.
func severityCounts(r *policy.Result) map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.Severity]++
	}
	return m
}

// counts summarises findings by severity for the CLI's one-line output.
func counts(m map[string]int) string {
	parts := []string{}
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		parts = append(parts, s+"="+strconv.Itoa(m[s]))
	}
	return strings.Join(parts, " ")
}

// coverage renders the pqtrail:* metadata properties of every scan in b.
func coverage(b *cbom.BOM) []string {
	scans, err := cbom.Scans(b)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range scans {
		prefix := ""
		if len(scans) > 1 {
			prefix = s.Tool + ": "
		}
		var paths []string
		for _, p := range s.Properties {
			if p.Name == propUnsafeAPI || p.Name == propUnsafeAPICount {
				continue // rendered as WARNING lines, not as a raw property
			}
			switch {
			case strings.HasPrefix(p.Name, "pqtrail:") && strings.HasSuffix(p.Name, "skipped.path"):
				paths = append(paths, p.Value)
			case strings.HasPrefix(p.Name, "pqtrail:"):
				out = append(out, prefix+strings.TrimPrefix(p.Name, "pqtrail:")+": "+p.Value)
			}
		}
		if len(paths) > 0 {
			out = append(out, prefix+"skipped (first "+strconv.Itoa(len(paths))+"): "+strings.Join(paths, ", "))
		}
	}
	return out
}

const (
	propUnsafeAPI      = "pqtrail:warning.unsafeApi"
	propUnsafeAPICount = "pqtrail:warning.unsafeApi.count"
)

// unsafeAPIWarnings lists JS/TS calls dropped because the API name cannot be
// stored as one token. The text matches the scanner's stderr line.
func unsafeAPIWarnings(b *cbom.BOM) []string {
	scans, err := cbom.Scans(b)
	if err != nil {
		return nil
	}
	var lines []string
	listed, count := 0, 0
	for _, s := range scans {
		if s.Imported || s.Tool != "pqtrail-scanner-jsts" {
			continue
		}
		for _, p := range s.Properties {
			switch p.Name {
			case propUnsafeAPICount:
				n, err := strconv.Atoi(p.Value)
				if err == nil && n > count {
					count = n
				}
			case propUnsafeAPI:
				line, ok := formatUnsafeAPI(p.Value)
				if !ok {
					line = "rejected API name (" + oneLine(p.Value) + ")"
				}
				lines = append(lines, line)
				listed++
			}
		}
	}
	if count > listed {
		lines = append(lines, fmt.Sprintf("%d more rejected API names are not listed individually", count-listed))
	}
	return lines
}

func formatUnsafeAPI(v string) (string, bool) {
	parts := strings.Split(v, "\t")
	if len(parts) != 4 {
		return "", false
	}
	line, err1 := strconv.Atoi(parts[1])
	col, err2 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || line < 1 || col < 1 || parts[0] == "" || parts[3] == "" {
		return "", false
	}
	if strings.ContainsAny(parts[0]+parts[3], "\r\n") {
		return "", false
	}
	return fmt.Sprintf("rejected API name at %s:%d:%d: %s", parts[0], line, col, parts[3]), true
}

func oneLine(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == 200 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}
