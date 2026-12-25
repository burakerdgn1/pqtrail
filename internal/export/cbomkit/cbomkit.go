// Package cbomkit exports a pqtrail policy bundle as a self-contained OPA
// bundle that CBOMkit (PQCA/cbomkit 2.5.0, docs/sources/cbomkit-2.5.0) can
// query through its Open Policy Agent compliance service.
//
// CBOMkit posts {"input": <CBOM>} to /v1/data/policies/<name> and decodes the
// reply as {"result": Map<String, List<OPAFinding>>} (OPAResponse.java). Every
// rule below data.policies.<name> is therefore part of the reply and must be a
// list of findings; a string or object there makes CBOMkit's decoder fail and
// the whole check report an error. The exported policies package holds nothing
// but the findings rule. The bundle contains
//
//   - pqtrail/<policy>/: the policy's non-test Rego modules, byte for byte;
//   - policies/<name>.rego: package policies.<name>, the findings rule;
//   - pqtrail_cbomkit/<name>.rego: package pqtrail_cbomkit.<name>, the
//     translation (evaluation date, asset classification, limitations);
//   - .manifest with the three package paths as roots and the pqtrail policy
//     digest as revision;
//   - README.md: origin, pinned revision, licence, export and check commands.
//
// The policy names assets by bom-ref. The translation gives every
// cryptographic asset without a bom-ref of its own (missing, empty, not a
// string, used twice) its location in the CBOM as bom-ref before it evaluates
// the policy, and puts the original one back into the findings.
//
// CBOMkit's result answers "is this asset quantum-safe?", so it is derived
// from the asset, using the policy's own classification predicates, and not
// from a table of rule ids: new rules need no change here. The one exception is
// the coverage notice, a rule id ending in -NOT-COVERED (see coverage_notice in
// adapterTemplate).
package cbomkit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"

	"pqtrail/internal/policy"
)

// CBOMkit finding results (OPAResult.java in CBOMkit 2.5.0).
const (
	QuantumSafe       = "quantum-safe"
	QuantumVulnerable = "quantum-vulnerable"
	Unknown           = "unknown"
	NotApplicable     = "na"
)

// limitations states what the translation loses. It is written into every
// exported bundle (data.pqtrail_cbomkit.<name>.info.limitations).
var limitations = []string{
	"Evaluation date: CBOMkit sends only the CBOM. Deadlines are compared with the date fixed at export, not with the day of the check; export again to move it.",
	"Deadlines: CBOMkit findings have no deadline field. Deadline, severity and source citation are only text in the finding's value and do not influence CBOMkit's overall status.",
	"Context: criticality, data shelf life, migration time, Mosca risk and protection need are not available. Every asset is evaluated with the policy's defaults, so stricter deadlines that depend on context never appear.",
	"Result: CBOMkit only distinguishes quantum-safe, quantum-vulnerable, unknown and na. A symmetric algorithm or hash with a finding above info (for example MD5, SHA-1, ECB, 3DES or RC4) is quantum-vulnerable, which CBOMkit treats as uncompliant. A recommended symmetric algorithm or hash with only info findings stays na.",
	"Hash without primitive: na needs a symmetric primitive in the CBOM or a policy that recognizes the hash by itself (optional predicate is_hash_function). Otherwise the hash is unknown.",
	"Not covered: an asset without any objection but with a coverage notice (rule id ending in -NOT-COVERED) is unknown, not quantum-vulnerable. CBOMkit treats unknown as uncompliant too.",
	"Identity: an asset without a usable bom-ref is reported under its location in the CBOM (for example pqtrail-location:/components/3). CBOMkit counts that finding but cannot show it at the component. Assets that share a bom-ref are evaluated separately and reported under the shared bom-ref.",
	"Severity: the severity in a finding's value is pqtrail's own judgement, not a rating by the authority whose document the finding cites.",
	"Classification: quantum-safe rests on the names and fields in the CBOM alone. If they contradict each other the result is unknown or quantum-vulnerable, never quantum-safe.",
	"Detail: finding messages and source locations are not transferred; findings that differ only in those are merged.",
	"Coverage: an asset without a finding is shown as unknown by CBOMkit but does not influence the overall status.",
	"Evidence: the result is not signed and not recorded in a pqtrail transparency log.",
}

// Name returns the CBOMkit policy name for a pqtrail policy name
// ("tr-02102-1" → "tr_02102_1"), i.e. the last segment of
// /v1/data/policies/<name> and CBOMkit's policyIdentifier.
func Name(policyName string) string { return strings.ReplaceAll(policyName, "-", "_") }

// ManifestPath is the bundle path of the OPA bundle manifest.
const ManifestPath = ".manifest"

// ReadmePath is the bundle path of the README. OPA ignores the file.
const ReadmePath = "README.md"

const dataFile = "data.json"

// FindingsPath returns the bundle path of the module CBOMkit queries.
func FindingsPath(policyName string) string { return "policies/" + Name(policyName) + ".rego" }

// AdapterPath returns the bundle path of the translation module.
func AdapterPath(policyName string) string { return "pqtrail_cbomkit/" + Name(policyName) + ".rego" }

var (
	bundlePathRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	queryRe      = regexp.MustCompile(`^data\.pqtrail\.([a-z][a-z0-9_]*)\.findings$`)
	nameRe       = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	commitRe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Options are the values Export fixes in the bundle.
type Options struct {
	// EvaluationDate (YYYY-MM-DD) is what deadlines are compared with. CBOMkit
	// sends only the CBOM, so deadline escalation (severity "critical" after a
	// passed deadline) is relative to this date, not to the day CBOMkit runs.
	EvaluationDate string
	// SourceCommit is the pqtrail commit the README names as pinned revision,
	// 40 lower-case hexadecimal digits. Export cannot check that it runs from
	// that commit. Empty: the README names the policy digest only.
	SourceCommit string
}

// Export builds the CBOMkit OPA bundle for the pqtrail policy ref under
// policyRoot.
//
// The policy must define the set crypto_assets and the predicates
// unresolved(a), is_pq(a), conflicting(a) and either quantum_vulnerable(a) or
// both is_classical_ka(a) and is_classical_sig(a);
// Export fails otherwise, and also if the resulting bundle does not compile.
// It may define is_hash_function(a) for hash functions the CBOM lists without
// a primitive.
//
// The result maps bundle-relative, "/"-separated paths to file contents; use
// WriteDir to store it. Export is deterministic.
func Export(policyRoot string, ref policy.Ref, opts Options) (map[string][]byte, error) {
	if t, err := time.Parse(time.DateOnly, opts.EvaluationDate); err != nil || t.Format(time.DateOnly) != opts.EvaluationDate {
		return nil, fmt.Errorf("cbomkit: evaluation date %q is not YYYY-MM-DD", opts.EvaluationDate)
	}
	if opts.SourceCommit != "" && !commitRe.MatchString(opts.SourceCommit) {
		return nil, fmt.Errorf("cbomkit: source commit %q is not a full commit hash (40 lower-case hexadecimal digits)", opts.SourceCommit)
	}
	b, err := policy.Load(policyRoot, ref)
	if err != nil {
		return nil, fmt.Errorf("cbomkit: %w", err)
	}
	out, err := export(b, opts)
	if err != nil {
		return nil, fmt.Errorf("cbomkit: policy %s: %w", ref, err)
	}
	return out, nil
}

func export(b *policy.Bundle, opts Options) (map[string][]byte, error) {
	name := Name(b.Ref.Name)
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("name %q is not usable as a Rego package name", name)
	}
	src, err := readBundle(b.Dir)
	if err != nil {
		return nil, err
	}
	// Bind the exported bytes to the digest Load computed (and that the
	// manifest records as revision): the directory must not have changed.
	if d := digest(src); d != b.Digest {
		return nil, fmt.Errorf("changed while exporting (digest %s, loaded %s)", d, b.Digest)
	}
	pkg, err := findingsPackage(src[dataFile])
	if err != nil {
		return nil, err
	}

	out := map[string][]byte{}
	modules := map[string]*ast.Module{}
	for _, p := range sortedKeys(src) {
		if !strings.HasSuffix(p, ".rego") || strings.HasSuffix(p, "_test.rego") {
			continue
		}
		mod, err := parse(p, src[p])
		if err != nil {
			return nil, err
		}
		if err := checkSelfContained(p, mod, pkg); err != nil {
			return nil, err
		}
		dst := "pqtrail/" + b.Ref.Name + "/" + p
		out[dst] = src[p]
		modules[dst] = mod
	}
	preds, err := classifiers(modules)
	if err != nil {
		return nil, err
	}

	for p, content := range map[string][]byte{
		FindingsPath(b.Ref.Name): findingsModule(name, pkg),
		AdapterPath(b.Ref.Name):  adapterModule(b, name, pkg, opts.EvaluationDate, preds),
	} {
		if modules[p], err = parse(p, content); err != nil {
			return nil, err
		}
		out[p] = content
	}
	c := ast.NewCompiler()
	if c.Compile(modules); c.Failed() {
		return nil, fmt.Errorf("exported bundle does not compile: %w", c.Errors)
	}
	if out[ManifestPath], err = manifestJSON(b, name, pkg); err != nil {
		return nil, err
	}
	out[ReadmePath] = readme(b, name, opts)
	return out, nil
}

func parse(name string, src []byte) (*ast.Module, error) {
	return ast.ParseModuleWithOpts(name, string(src), ast.ParserOptions{RegoVersion: ast.RegoV1})
}

// checkSelfContained rejects modules outside package pqtrail.<pkg> and
// references to other data documents. data.json is not exported, so such a
// reference would silently be undefined in the exported bundle.
func checkSelfContained(name string, mod *ast.Module, pkg string) error {
	own := ast.MustParseRef("data.pqtrail." + pkg)
	if !mod.Package.Path.Equal(own) {
		return fmt.Errorf("%s: package is %s, want %s", name, mod.Package.Path, own)
	}
	var bad error
	check := func(r ast.Ref) bool {
		if bad == nil && r[0].Equal(ast.DefaultRootDocument) && !r.HasPrefix(own) {
			bad = fmt.Errorf("%s: reference %s outside %s cannot be exported", name, r, own)
		}
		return false
	}
	for _, imp := range mod.Imports {
		if r, ok := imp.Path.Value.(ast.Ref); ok {
			check(r)
		}
	}
	for _, rule := range mod.Rules {
		ast.WalkRefs(rule, check)
	}
	return bad
}

// predicates are the policy's classification predicates that differ between
// policies.
type predicates struct {
	vulnerable []string // identify classical asymmetric mechanisms
	hash       bool     // is_hash_function(a) is defined
}

// classifiers checks that the policy defines the predicates the adapter calls.
func classifiers(modules map[string]*ast.Module) (predicates, error) {
	have := map[string]bool{}
	assets := false
	for _, m := range modules {
		for _, r := range m.Rules {
			if len(r.Head.Args) == 1 {
				have[r.Head.Ref().String()] = true
			}
			if len(r.Head.Args) == 0 && r.Head.Name == "crypto_assets" {
				assets = true
			}
		}
	}
	if !assets {
		return predicates{}, errors.New("set crypto_assets not defined")
	}
	for _, n := range []string{"unresolved", "is_pq", "conflicting"} {
		if !have[n] {
			return predicates{}, fmt.Errorf("classification predicate %s(a) not defined", n)
		}
	}
	switch {
	case have["quantum_vulnerable"]:
		return predicates{[]string{"quantum_vulnerable"}, have["is_hash_function"]}, nil
	case have["is_classical_ka"] && have["is_classical_sig"]:
		return predicates{[]string{"is_classical_ka", "is_classical_sig"}, have["is_hash_function"]}, nil
	}
	return predicates{}, errors.New("classification predicates quantum_vulnerable(a) or is_classical_ka(a) and is_classical_sig(a) not defined")
}

// WriteDir writes an exported bundle to dir, which must not exist or be
// empty. The directory can then be served with `opa run --server --bundle dir`
// or packed with `opa build --bundle dir`.
func WriteDir(dir string, files map[string][]byte) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("cbomkit: %w", err)
		}
	case err != nil:
		return fmt.Errorf("cbomkit: %w", err)
	case len(entries) > 0:
		return fmt.Errorf("cbomkit: output directory %s is not empty", dir)
	}
	for _, p := range sortedKeys(files) {
		if !bundlePathRe.MatchString(p) || strings.Contains("/"+p+"/", "/../") || strings.Contains("/"+p+"/", "/./") {
			return fmt.Errorf("cbomkit: unsafe bundle path %q", p)
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return fmt.Errorf("cbomkit: %w", err)
		}
		if err := os.WriteFile(dst, files[p], 0o600); err != nil {
			return fmt.Errorf("cbomkit: %w", err)
		}
	}
	return nil
}

// readBundle reads the files of a policy directory a second time, because
// policy.Bundle does not expose them. Size limits were enforced by
// policy.Load; the caller compares the digest with the loaded one.
func readBundle(dir string) (map[string][]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	files := map[string][]byte{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("not a regular file: %s", p)
		}
		if !bundlePathRe.MatchString(p) {
			return fmt.Errorf("unsupported file name: %q", p)
		}
		content, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		files[p] = content
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// digest recomputes policy.Bundle.Digest: "sha256:" + hex(sha256(JCS of
// {relpath: sha256hex})). Paths match bundlePathRe, so they need no JSON
// escaping and sort.Strings is the JCS key order (ASCII).
func digest(files map[string][]byte) string {
	var m bytes.Buffer
	m.WriteByte('{')
	for i, p := range sortedKeys(files) {
		if i > 0 {
			m.WriteByte(',')
		}
		sum := sha256.Sum256(files[p])
		fmt.Fprintf(&m, "%q:%q", p, hex.EncodeToString(sum[:]))
	}
	m.WriteByte('}')
	sum := sha256.Sum256(m.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:])
}

// findingsPackage returns the Rego package name of the pqtrail findings
// query declared in data.json ("data.pqtrail.tr02102_1.findings" →
// "tr02102_1").
func findingsPackage(dataJSON []byte) (string, error) {
	var md struct {
		Pqtrail struct {
			Policy struct {
				Query string `json:"query"`
			} `json:"policy"`
		} `json:"pqtrail"`
	}
	if err := json.Unmarshal(dataJSON, &md); err != nil {
		return "", fmt.Errorf("%s: %w", dataFile, err)
	}
	m := queryRe.FindStringSubmatch(md.Pqtrail.Policy.Query)
	if m == nil {
		return "", fmt.Errorf("%s: invalid query %q", dataFile, md.Pqtrail.Policy.Query)
	}
	return m[1], nil
}

const findingsTemplate = `# Code generated by pqtrail (internal/export/cbomkit). DO NOT EDIT.
# SPDX-License-Identifier: Apache-2.0
#
# CBOMkit queries /v1/data/policies/@NAME@. It reads every rule of this
# package as a list of findings, so nothing but findings may be defined here.
# See data.pqtrail_cbomkit.@NAME@.info for origin, evaluation date and
# limitations.
package policies.@NAME@

import data.pqtrail_cbomkit.@NAME@ as adapter

findings contains finding if {
	some f in adapter.evaluation.findings
	finding := {
		"bom-ref": adapter.bom_ref(f),
		"result": adapter.result(f),
		"rule": f.rule_id,
		"property": "severity",
		"value": adapter.value(f),
	}
}
`

const adapterTemplate = `# Code generated by pqtrail (internal/export/cbomkit). DO NOT EDIT.
# SPDX-License-Identifier: Apache-2.0
#
# Translates findings of the pqtrail policy
# @REF@
# (@DIGEST@)
# to the findings CBOMkit 2.5.0 reads from OPA.
#
# Limitations of the translation:
@LIMITS_COMMENT@
package pqtrail_cbomkit.@NAME@

import data.pqtrail.@PKG@ as policy

info := {
	"policy": @REF_JSON@,
	"policy_digest": @DIGEST_JSON@,
	"evaluation_date": @DATE_JSON@,
	"limitations": [
@LIMITS_JSON@
	],
}

# Identity of the assets.
#
# CycloneDX lets a component omit its bom-ref, and nothing stops a CBOM from
# using one twice. The policy names an asset by its bom-ref alone, so such
# assets would share findings and results. Before the evaluation every
# cryptographic asset without a bom-ref of its own (missing, empty, not a
# string, or shared with another asset) gets its location as bom-ref, for
# example "pqtrail-location:/components/3". bom_ref undoes this for the output.
asset_nodes contains {"path": path, "ref": object.get(node, "bom-ref", "")} if {
	walk(input, [path, node])
	node.type == "cryptographic-asset"
}

paths_by_ref[node.ref] contains node.path if {
	some node in asset_nodes
	is_string(node.ref)
	node.ref != ""
}

# The same as one complete value: OPA would otherwise search all assets again
# for every bom-ref that is looked up.
ref_paths := paths_by_ref

has_own_ref(node) if count(ref_paths[node.ref]) == 1

location_key(path) := concat("", [location_prefix, pointer]) if {
	pointer := concat("", [segment |
		some step in path
		segment := concat("", ["/", replace(replace(sprintf("%v", [step]), "~", "~0"), "/", "~1")])
	])
}

# No bom-ref of the CBOM begins with location_prefix, so a location key never
# equals a real bom-ref.
default location_prefix := "pqtrail-location:"

location_prefix := sprintf("pqtrail-location-%d:", [min(free)]) if {
	count(taken_prefixes) > 0
	free := {n |
		some n in numbers.range(1, count(taken_prefixes) + 1)
		not sprintf("pqtrail-location-%d", [n]) in taken_prefixes
	}
}

taken_prefixes contains split(ref, ":")[0] if {
	walk(input, [_, node])
	ref := node["bom-ref"]
	is_string(ref)
	startswith(ref, "pqtrail-location")
}

original_refs[location_key(node.path)] := node.ref if {
	some node in asset_nodes
	count(ref_paths[node.ref]) > 1
}

# The pqtrail policy input, built from the CBOM that CBOMkit sends as input.
request := {"bom": bom, "evaluation_date": info.evaluation_date} if {
	bom := json.patch(input, [patch |
		some node in asset_nodes
		not has_own_ref(node)
		patch := {"op": "add", "path": array.concat(node.path, ["bom-ref"]), "value": location_key(node.path)}
	])
}

# The policy is evaluated once per query, with request as its input: the
# findings and the sets of bom-refs from which result decides.
evaluation := e if {
	e := policy_evaluation with input as request
}

# The rules from here to symmetric_refs are only meaningful inside evaluation.
policy_evaluation := {
	"findings": policy.findings,
	"unresolved": unresolved_refs,
	"vulnerable": vulnerable_refs,
	"conflicting": conflicting_refs,
	"pq": pq_refs,
	"symmetric": symmetric_refs,
}

unresolved_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	policy.unresolved(a)
}

@VULNERABLE@
conflicting_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	policy.conflicting(a)
}

pq_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	policy.is_pq(a)
}

# CycloneDX primitives that are never asymmetric.
symmetric_primitives := {
	"ae", "block-cipher", "drbg", "hash", "kdf",
	"key-wrap", "mac", "stream-cipher", "xof",
}

symmetric_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	a.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
}

@HASH@
# A coverage notice says that no rule of the policy matches the asset. It is no
# statement about the asset, whatever its severity, so it is not an objection.
# pqtrail policies give this finding a rule id that ends in -NOT-COVERED.
coverage_notice(f) if endswith(f.rule_id, "-NOT-COVERED")

notice_refs contains asset_key(f) if {
	some f in evaluation.findings
	coverage_notice(f)
}

# Assets with at least one finding that is an objection.
objection_refs contains asset_key(f) if {
	some f in evaluation.findings
	f.severity != "info"
	not coverage_notice(f)
}

# asset_key: the bom-ref the policy saw. bom_ref: the one CBOMkit knows.
# CBOMkit requires a string.
asset_key(f) := f.asset_ref if {
	is_string(f.asset_ref)
} else := ""

bom_ref(f) := object.get(original_refs, asset_key(f), asset_key(f))

# result answers "is this asset quantum-safe?" for the asset of finding f.
# An asset gets one result for all its findings. In this order:
#   - An asset that cannot be classified is unknown.
#   - A quantum-vulnerable asset is quantum-vulnerable.
#   - An asset whose fields contradict each other is unknown.
#   - A post-quantum asset is quantum-safe only if no finding objects to it
#     (severity above info) and the policy covers it: a parameter set the
#     policy does not recommend is unknown, not safe.
#   - A symmetric algorithm or hash with an objection is quantum-vulnerable,
#     which CBOMkit 2.5.0 treats as uncompliant. CBOMkit has no fifth result
#     for a classical weakness that is not a quantum break.
#   - A symmetric algorithm or hash with only a coverage notice, or with a
#     notice and info findings, is unknown: the policy did not assess it.
#   - Any other symmetric algorithm or hash is na.
#   - Everything else is unknown, also a finding whose asset is not in the CBOM.
result(f) := "unknown" if {
	asset_key(f) in evaluation.unresolved
} else := "quantum-vulnerable" if {
	asset_key(f) in evaluation.vulnerable
} else := "unknown" if {
	asset_key(f) in evaluation.conflicting
} else := "unknown" if {
	asset_key(f) in evaluation.pq
	asset_key(f) in objection_refs
} else := "unknown" if {
	asset_key(f) in evaluation.pq
	asset_key(f) in notice_refs
} else := "quantum-safe" if {
	asset_key(f) in evaluation.pq
} else := "quantum-vulnerable" if {
	asset_key(f) in evaluation.symmetric
	asset_key(f) in objection_refs
} else := "unknown" if {
	asset_key(f) in notice_refs
} else := "na" if {
	asset_key(f) in evaluation.symmetric
} else := "unknown"

value(f) := sprintf("%s; deadline %s; evaluated as of %s; %s %s section %s%s", [
	f.severity, deadline(f), info.evaluation_date,
	f.source.document, f.source.version, f.source.section, page(f),
])

deadline(f) := "none" if {
	f.deadline == ""
} else := f.deadline

page(f) := "" if {
	f.source.page == ""
} else := sprintf(", p. %s", [f.source.page])
`

const vulnerableTemplate = `vulnerable_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	policy.@PREDICATE@(a)
}

`

// hashTemplate is used if the policy defines is_hash_function.
const hashTemplate = `# A hash the policy recognizes without a primitive in the CBOM. Certificates,
# protocols and keys have free-text names and do not count.
symmetric_refs contains a["bom-ref"] if {
	some a in policy.crypto_assets
	object.get(a, ["cryptoProperties", "assetType"], "algorithm") == "algorithm"
	policy.is_hash_function(a)
}

`

func findingsModule(name, pkg string) []byte {
	return []byte(strings.NewReplacer("@NAME@", name, "@PKG@", pkg).Replace(findingsTemplate))
}

func adapterModule(b *policy.Bundle, name, pkg, evaluationDate string, p predicates) []byte {
	var comment, list, vuln []string
	for _, l := range limitations {
		comment = append(comment, "# - "+l)
		list = append(list, fmt.Sprintf("\t\t%q,", l))
	}
	for _, v := range p.vulnerable {
		vuln = append(vuln, strings.ReplaceAll(vulnerableTemplate, "@PREDICATE@", v))
	}
	hash := ""
	if p.hash {
		hash = hashTemplate
	}
	// All quoted values are plain ASCII, for which %q yields a JSON string.
	return []byte(strings.NewReplacer(
		"@NAME@", name,
		"@PKG@", pkg,
		"@REF@", b.Ref.String(),
		"@DIGEST@", b.Digest,
		"@REF_JSON@", fmt.Sprintf("%q", b.Ref.String()),
		"@DIGEST_JSON@", fmt.Sprintf("%q", b.Digest),
		"@DATE_JSON@", fmt.Sprintf("%q", evaluationDate),
		"@LIMITS_COMMENT@", strings.Join(comment, "\n"),
		"@LIMITS_JSON@", strings.Join(list, "\n"),
		"@VULNERABLE@\n", strings.Join(vuln, ""),
		"@HASH@\n", hash,
	).Replace(adapterTemplate))
}

const readmeTemplate = `# @REF@ for CBOMkit

This directory is an Open Policy Agent (OPA) bundle generated by
[pqtrail](@URL@). It holds the pqtrail policy @REF@ and a
translation of its findings to the format CBOMkit reads. CBOMkit queries it as
policy @NAME@ (@BT@/v1/data/policies/@NAME@@BT@).

@REVIEW@ The severities and the
mapping to CBOMkit results are pqtrail's own.

| | |
| --- | --- |
| Source | @URL@ |
| Policy | @BT@@REF@@BT@ |
| Policy digest | @BT@@DIGEST@@BT@ (@BT@revision@BT@ in @BT@.manifest@BT@) |
| pqtrail commit | @COMMIT@ |
| Evaluation date | @DATE@ |
| License | Apache-2.0 |

## Contents

- @BT@policies/@BT@: the findings rule CBOMkit queries.
- @BT@pqtrail_cbomkit/@BT@: the translation, with its limitations at the top of the file.
- @BT@pqtrail/@BT@: the policy modules, copied unchanged from pqtrail.

The three directories depend on each other. Load the whole directory, not single
files.

The CBOMkit 2.x backend sends CycloneDX 1.6, while pqtrail itself writes 1.7.
Fields that only 1.7 has, such as @BT@algorithmFamily@BT@, are missing then, and the
policy decides from what 1.6 provides.

CBOMkit sends only the CBOM, without a date. The evaluation date is therefore
fixed at export, and deadlines are compared with it, not with the day of the
check. To move it, export again with a later @BT@--date@BT@.

## Export

The files are generated. Do not edit them; change the policy or the exporter in
pqtrail and export again. In a pqtrail checkout @CHECKOUT@:

@BT@@BT@@BT@sh
npm ci --ignore-scripts --prefix scanners/jsts
make build
@EXPORT@
@BT@@BT@@BT@

@BT@--out@BT@ names a new or empty directory. The same policy, date and
commit give the same files, byte for byte.

## Check

From the root of the CBOMkit repository, with this directory at
@BT@opa/@NAME@/@BT@:

@BT@@BT@@BT@sh
opa test opa/
opa eval -d opa/ -i example/keycloak-cbom.json 'data.policies.@NAME@.findings'
@BT@@BT@@BT@
`

const sourceURL = "https://github.com/burakerdgn1/pqtrail"

func readme(b *policy.Bundle, name string, opts Options) []byte {
	// Only these policies cite documents of the BSI alone.
	review := "The authority whose document the policy cites has not reviewed it."
	if strings.HasPrefix(b.Ref.Name, "tr-") || strings.HasPrefix(b.Ref.Name, "bsi-") {
		review = "The German Federal Office for Information Security (BSI), whose documents the\npolicy cites, has not reviewed it."
	}
	command := []string{"bin/pqtrail export cbomkit", "--policy " + b.Ref.String(), "--date " + opts.EvaluationDate}
	commit, checkout := "not recorded at export; the policy digest is the pinned revision", "whose policy has the digest above"
	if opts.SourceCommit != "" {
		command = append(command, "--source-commit "+opts.SourceCommit)
		commit, checkout = "`"+opts.SourceCommit+"`", "of the commit above"
	}
	command = append(command, "--out /path/to/new-directory")
	return []byte(strings.NewReplacer(
		"@BT@", "`",
		"@NAME@", name,
		"@REF@", b.Ref.String(),
		"@URL@", sourceURL,
		"@REVIEW@", review,
		"@DIGEST@", b.Digest,
		"@COMMIT@", commit,
		"@DATE@", opts.EvaluationDate,
		"@CHECKOUT@", checkout,
		"@EXPORT@", strings.Join(command, " \\\n  "),
	).Replace(readmeTemplate))
}

func manifestJSON(b *policy.Bundle, name, pkg string) ([]byte, error) {
	m := struct {
		Revision    string         `json:"revision"`
		Roots       []string       `json:"roots"`
		RegoVersion int            `json:"rego_version"`
		Metadata    map[string]any `json:"metadata"`
	}{
		Revision: b.Digest,
		// Narrow roots, so that several exported policies can be loaded
		// into one OPA instance.
		Roots:       []string{"policies/" + name, "pqtrail/" + pkg, "pqtrail_cbomkit/" + name},
		RegoVersion: 1,
		Metadata: map[string]any{
			"generator":      "pqtrail internal/export/cbomkit",
			"pqtrail_policy": b.Ref.String(),
			"cbomkit_policy": name,
		},
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return append(raw, '\n'), nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
