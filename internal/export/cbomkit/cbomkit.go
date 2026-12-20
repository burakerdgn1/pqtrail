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
//     digest as revision.
//
// CBOMkit's result answers "is this asset quantum-safe?", so it is derived
// from the asset, using the policy's own classification predicates, and not
// from a table of rule ids: new rules need no change here.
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

const dataFile = "data.json"

// FindingsPath returns the bundle path of the module CBOMkit queries.
func FindingsPath(policyName string) string { return "policies/" + Name(policyName) + ".rego" }

// AdapterPath returns the bundle path of the translation module.
func AdapterPath(policyName string) string { return "pqtrail_cbomkit/" + Name(policyName) + ".rego" }

var (
	bundlePathRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	queryRe      = regexp.MustCompile(`^data\.pqtrail\.([a-z][a-z0-9_]*)\.findings$`)
	nameRe       = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// Export builds the CBOMkit OPA bundle for the pqtrail policy ref under
// policyRoot. evaluationDate (YYYY-MM-DD) is written into the bundle: CBOMkit
// sends only the CBOM, so deadline escalation (severity "critical" after a
// passed deadline) is relative to this date, not to the day CBOMkit runs.
//
// The policy must define the set crypto_assets and the predicates
// unresolved(a), is_pq(a), conflicting(a) and either quantum_vulnerable(a) or
// both is_classical_ka(a) and is_classical_sig(a);
// Export fails otherwise, and also if the resulting bundle does not compile.
//
// The result maps bundle-relative, "/"-separated paths to file contents; use
// WriteDir to store it. Export is deterministic.
func Export(policyRoot string, ref policy.Ref, evaluationDate string) (map[string][]byte, error) {
	if t, err := time.Parse(time.DateOnly, evaluationDate); err != nil || t.Format(time.DateOnly) != evaluationDate {
		return nil, fmt.Errorf("cbomkit: evaluation date %q is not YYYY-MM-DD", evaluationDate)
	}
	b, err := policy.Load(policyRoot, ref)
	if err != nil {
		return nil, fmt.Errorf("cbomkit: %w", err)
	}
	out, err := export(b, evaluationDate)
	if err != nil {
		return nil, fmt.Errorf("cbomkit: policy %s: %w", ref, err)
	}
	return out, nil
}

func export(b *policy.Bundle, evaluationDate string) (map[string][]byte, error) {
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
	vulnerable, err := classifiers(modules)
	if err != nil {
		return nil, err
	}

	for p, content := range map[string][]byte{
		FindingsPath(b.Ref.Name): findingsModule(name, pkg),
		AdapterPath(b.Ref.Name):  adapterModule(b, name, pkg, evaluationDate, vulnerable),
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

// classifiers checks that the policy defines the predicates the adapter calls
// and returns those that identify classical asymmetric mechanisms.
func classifiers(modules map[string]*ast.Module) ([]string, error) {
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
		return nil, errors.New("set crypto_assets not defined")
	}
	for _, n := range []string{"unresolved", "is_pq", "conflicting"} {
		if !have[n] {
			return nil, fmt.Errorf("classification predicate %s(a) not defined", n)
		}
	}
	switch {
	case have["quantum_vulnerable"]:
		return []string{"quantum_vulnerable"}, nil
	case have["is_classical_ka"] && have["is_classical_sig"]:
		return []string{"is_classical_ka", "is_classical_sig"}, nil
	}
	return nil, errors.New("classification predicates quantum_vulnerable(a) or is_classical_ka(a) and is_classical_sig(a) not defined")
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
	request := adapter.request
	some f in data.pqtrail.@PKG@.findings with input as request
	finding := {
		"bom-ref": f.asset_ref,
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

info := {
	"policy": @REF_JSON@,
	"policy_digest": @DIGEST_JSON@,
	"evaluation_date": @DATE_JSON@,
	"limitations": [
@LIMITS_JSON@
	],
}

# The pqtrail policy input, built from the CBOM that CBOMkit sends as input.
request := {"bom": input, "evaluation_date": info.evaluation_date}

# crypto_assets: the same assets, at any depth, that the policy evaluates.
crypto_assets contains a if {
	req := request
	some a in data.pqtrail.@PKG@.crypto_assets with input as req
}

ref(a) := object.get(a, "bom-ref", "")

unresolved_refs contains ref(a) if {
	req := request
	some a in crypto_assets
	data.pqtrail.@PKG@.unresolved(a) with input as req
}

@VULNERABLE@
pq_refs contains ref(a) if {
	req := request
	some a in crypto_assets
	data.pqtrail.@PKG@.is_pq(a) with input as req
}

@CONFLICTING@
# Assets with at least one finding that is an objection.
objection_refs contains f.asset_ref if {
	req := request
	some f in data.pqtrail.@PKG@.findings with input as req
	f.severity != "info"
}

# CycloneDX primitives that are never asymmetric.
symmetric_primitives := {
	"ae", "block-cipher", "drbg", "hash", "kdf",
	"key-wrap", "mac", "stream-cipher", "xof",
}

symmetric_refs contains ref(a) if {
	some a in crypto_assets
	a.cryptoProperties.algorithmProperties.primitive in symmetric_primitives
}

# result answers "is this asset quantum-safe?" for the asset of finding f.
# An asset gets one result for all its findings. A post-quantum asset is
# quantum-safe only if no finding objects to it (severity info): a parameter
# set the policy does not recommend is unknown, not safe. Assets that cannot
# be classified or whose fields contradict each other are unknown as well.
# A symmetric algorithm or hash is na only when no finding objects to it.
# An objection (severity above info) is quantum-vulnerable, which CBOMkit
# 2.5.0 treats as uncompliant. CBOMkit has no fifth result for a classical
# weakness that is not a quantum break.
result(f) := "unknown" if {
	f.asset_ref in unresolved_refs
} else := "quantum-vulnerable" if {
	f.asset_ref in vulnerable_refs
} else := "unknown" if {
	f.asset_ref in conflicting_refs
} else := "unknown" if {
	f.asset_ref in pq_refs
	f.asset_ref in objection_refs
} else := "quantum-safe" if {
	f.asset_ref in pq_refs
} else := "quantum-vulnerable" if {
	f.asset_ref in symmetric_refs
	f.asset_ref in objection_refs
} else := "na" if {
	f.asset_ref in symmetric_refs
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

const vulnerableTemplate = `vulnerable_refs contains ref(a) if {
	req := request
	some a in crypto_assets
	data.pqtrail.@PKG@.@PREDICATE@(a) with input as req
}

`

const conflictingTemplate = `conflicting_refs contains ref(a) if {
	req := request
	some a in crypto_assets
	data.pqtrail.@PKG@.conflicting(a) with input as req
}

`

func findingsModule(name, pkg string) []byte {
	return []byte(strings.NewReplacer("@NAME@", name, "@PKG@", pkg).Replace(findingsTemplate))
}

func adapterModule(b *policy.Bundle, name, pkg, evaluationDate string, vulnerable []string) []byte {
	var comment, list, vuln []string
	for _, l := range limitations {
		comment = append(comment, "# - "+l)
		list = append(list, fmt.Sprintf("\t\t%q,", l))
	}
	for _, p := range vulnerable {
		vuln = append(vuln, strings.NewReplacer("@PKG@", pkg, "@PREDICATE@", p).Replace(vulnerableTemplate))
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
		"@CONFLICTING@\n", strings.ReplaceAll(conflictingTemplate, "@PKG@", pkg),
	).Replace(adapterTemplate))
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
