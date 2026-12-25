package cbomkit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"pqtrail/internal/jcs"
	"pqtrail/internal/policy"
)

const (
	policyRoot  = "../../../policy"
	corpusGlob  = "../../../corpus/jsts/*/expected.cbom.json"
	smallCBOM   = "../../policy/testdata/small.cbom.json"
	upstreamDir = "../../../docs/sources/cbomkit-2.5.0"
	date        = "2026-06-01"
)

// trPolicy returns the TR-02102-1 policy in the version on disk.
func trPolicy(t *testing.T) policy.Ref {
	t.Helper()
	for _, ref := range policyRefs(t) {
		if ref.Name == "tr-02102-1" {
			return ref
		}
	}
	t.Fatal("policy tr-02102-1 not found")
	return policy.Ref{}
}

// opaResponse and opaFinding mirror OPAResponse.java and OPAFinding.java.
// Decoding is stricter than CBOMkit's: unknown fields, missing required
// fields and unknown result values are errors here.
type opaResponse struct {
	Result map[string][]opaFinding `json:"result"`
}

type opaFinding struct {
	Rule           *string   `json:"rule"`
	Result         *string   `json:"result"`
	Value          *string   `json:"value"`
	ReferenceList  *[]string `json:"referenceList"`
	ReferenceValue *float32  `json:"referenceValue"`
	BomRef         *string   `json:"bom-ref"`
	Property       *string   `json:"property"`
}

// decodeResponse does what OPAComplianceService.getFindings does, strictly.
func decodeResponse(raw []byte) ([]opaFinding, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var resp opaResponse
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("not an OPAResponse: %w\n%.500s", err, raw)
	}
	fs, ok := resp.Result["findings"]
	if !ok || fs == nil {
		return nil, fmt.Errorf("no result.findings: CBOMkit would report full compliance\n%.500s", raw)
	}
	if len(resp.Result) != 1 {
		return nil, fmt.Errorf("unexpected rules next to findings: %v", sortedKeys(resp.Result))
	}
	for _, f := range fs {
		if f.Rule == nil || f.Result == nil || f.BomRef == nil || f.Property == nil || f.Value == nil {
			return nil, fmt.Errorf("finding with missing field: %+v", f)
		}
		switch *f.Result {
		case QuantumSafe, QuantumVulnerable, Unknown, NotApplicable:
		default:
			return nil, fmt.Errorf("finding %s: result %q", *f.Rule, *f.Result)
		}
	}
	return fs, nil
}

// wrapInput is OPAComplianceService.wrapInput.
func wrapInput(cbom []byte) []byte {
	return []byte(`{"input":` + string(cbom) + "}")
}

// policyRefs lists the policies on disk, so that new ones are covered.
func policyRefs(t *testing.T) []policy.Ref {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(policyRoot, "*", dataFile))
	if err != nil {
		t.Fatal(err)
	}
	var refs []policy.Ref
	for _, p := range paths {
		var md struct {
			Pqtrail struct {
				Policy struct{ Name, Version string }
			}
		}
		if err := json.Unmarshal(readFile(t, p), &md); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		refs = append(refs, policy.Ref{Name: md.Pqtrail.Policy.Name, Version: md.Pqtrail.Policy.Version})
	}
	if len(refs) == 0 {
		t.Fatal("no policies found")
	}
	return refs
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// cboms returns all test CBOMs: the scanner corpus, the policy test CBOM and
// the post-quantum and edge cases the corpus lacks.
func cboms(t *testing.T) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(corpusGlob)
	if err != nil || len(paths) == 0 {
		t.Fatalf("no corpus CBOMs: %v", err)
	}
	out := map[string][]byte{
		"small": readFile(t, smallCBOM),
		"edge":  edgeCBOM(t),
		"empty": []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`),
	}
	for _, p := range paths {
		out[filepath.Base(filepath.Dir(p))] = readFile(t, p)
	}
	return out
}

func asset(ref, name, primitive string) map[string]any {
	return map[string]any{
		"type": "cryptographic-asset", "bom-ref": ref, "name": name,
		"cryptoProperties": map[string]any{
			"assetType":           "algorithm",
			"algorithmProperties": map[string]any{"primitive": primitive},
		},
	}
}

func edgeCBOM(t *testing.T) []byte {
	t.Helper()
	// The first four follow CBOMkit 2.5.0's quantum_safe_test.rego.
	mlkem := asset("alg-mlkem768", "ml-kem", "kem")
	mlkem["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["parameterSetIdentifier"] = "768"
	legacyECDH := asset("legacy-ecdh", "ECDH-P-192 (pre-ML-KEM-768 legacy)", "key-agree")
	legacyProps := legacyECDH["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	legacyProps["algorithmFamily"], legacyProps["ellipticCurve"] = "ECDH", "nist/P-192"
	aes256 := asset("alg-aes256", "AES-256-GCM", "ae")
	aesProps := aes256["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	aesProps["algorithmFamily"], aesProps["parameterSetIdentifier"], aesProps["mode"] = "AES", "256", "gcm"
	raw, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6",
		"components": []any{
			asset("alg-ecdh", "ECDH", "key-agree"),
			asset("alg-x25519", "X25519", "key-agree"),
			aes256,
			mlkem,
			asset("hybrid", "X25519MLKEM768", "kem"),
			asset("mlkem512", "ML-KEM-512", "kem"),
			asset("mldsa65", "ML-DSA-65", "signature"),
			asset("rsa", "RSA", "pke"),
			asset("exotic-sig", "SomeNewSignature", "signature"),
			legacyECDH,
			asset("entrust", "Entrust-RSA-2048", "pke"),
			asset("contradiction", "ML-KEM-768", "hash"),
			map[string]any{
				"type": "library", "bom-ref": "outer", "name": "outer",
				"components": []any{map[string]any{
					"type": "library", "bom-ref": "inner", "name": "inner",
					"components": []any{asset("nested-md5", "MD5", "hash"), asset("nested-rsa", "RSA-1024", "pke")},
				}},
			},
			asset("exotic-other", "SomethingElse", "other"),
			asset("md5", "MD5", "hash"),
			asset("unresolved", "UNRESOLVED", "hash"),
			map[string]any{
				"type": "cryptographic-asset", "bom-ref": "key", "name": "key",
				"cryptoProperties": map[string]any{"assetType": "related-crypto-material"},
			},
			map[string]any{"type": "library", "bom-ref": "lib", "name": "openssl"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exportDir(t *testing.T, ref policy.Ref, evaluationDate string) string {
	t.Helper()
	files, err := Export(policyRoot, ref, Options{EvaluationDate: evaluationDate})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := WriteDir(dir, files); err != nil {
		t.Fatalf("WriteDir: %v", err)
	}
	return dir
}

// cbomkitQuery returns a function that answers CBOMkit's request body as
// POST /v1/data/policies/<name> of an OPA server with the bundles loaded does
// (default, non-strict builtin errors).
func cbomkitQuery(t *testing.T, policyName string, bundleDirs ...string) func(body []byte) []byte {
	t.Helper()
	opts := []func(*rego.Rego){rego.Query("data.policies." + Name(policyName))}
	for _, d := range bundleDirs {
		opts = append(opts, rego.LoadBundle(d))
	}
	pq, err := rego.New(opts...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("load bundle: %v", err)
	}
	return func(body []byte) []byte {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var req map[string]any
		if err := dec.Decode(&req); err != nil {
			t.Fatal(err)
		}
		rs, err := pq.Eval(context.Background(), rego.EvalInput(req["input"]))
		if err != nil {
			t.Fatalf("eval: %v", err)
		}
		resp := map[string]any{}
		if len(rs) == 1 {
			resp["result"] = rs[0].Expressions[0].Value
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
}

// triple identifies a finding by what CBOMkit gets to see.
type triple struct{ bomRef, rule, value string }

// pqtrailFindings evaluates the original policy with pqtrail's own engine.
func pqtrailFindings(t *testing.T, ref policy.Ref, cbom []byte) map[triple]bool {
	t.Helper()
	canon, err := jcs.Canonicalize(cbom)
	if err != nil {
		t.Fatal(err)
	}
	b, err := policy.Load(policyRoot, ref)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	res, err := policy.Evaluate(context.Background(), b, canon, "sha256:"+hex.EncodeToString(sum[:]), date)
	if err != nil {
		t.Fatalf("pqtrail evaluation: %v", err)
	}
	out := map[triple]bool{}
	for _, f := range res.Findings {
		deadline, page := f.Deadline, ""
		if deadline == "" {
			deadline = "none"
		}
		if f.Source.Page != "" {
			page = ", p. " + f.Source.Page
		}
		out[triple{f.AssetRef, f.RuleID, fmt.Sprintf("%s; deadline %s; evaluated as of %s; %s %s section %s%s",
			f.Severity, deadline, date, f.Source.Document, f.Source.Version, f.Source.Section, page)}] = true
	}
	return out
}

// Every exported policy yields, for every CBOM, exactly pqtrail's findings,
// in the shape CBOMkit's Java classes accept, and the same bytes each time.
func TestFindingsMatchPqtrail(t *testing.T) {
	t.Parallel()
	boms := cboms(t)
	for _, ref := range policyRefs(t) {
		t.Run(ref.Name, func(t *testing.T) {
			t.Parallel()
			query := cbomkitQuery(t, ref.Name, exportDir(t, ref, date))
			total := 0
			for _, name := range sortedKeys(boms) {
				raw := query(wrapInput(boms[name]))
				fs, err := decodeResponse(raw)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				got := map[triple]bool{}
				for _, f := range fs {
					if *f.Property != "severity" {
						t.Errorf("%s: property %q", name, *f.Property)
					}
					got[triple{*f.BomRef, *f.Rule, *f.Value}] = true
				}
				want := pqtrailFindings(t, ref, boms[name])
				if !reflect.DeepEqual(got, want) || len(got) != len(fs) {
					t.Errorf("%s: %d findings (%d distinct)\n got %v\nwant %v", name, len(fs), len(got), got, want)
				}
				if again := query(wrapInput(boms[name])); !bytes.Equal(raw, again) {
					t.Errorf("%s: output not deterministic", name)
				}
				total += len(fs)
			}
			if total == 0 {
				t.Error("no findings at all")
			}
		})
	}
}

// resultsByRef returns the distinct results per bom-ref.
func resultsByRef(t *testing.T, raw []byte) map[string][]string {
	t.Helper()
	fs, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, f := range fs {
		if !contains(out[*f.BomRef], *f.Result) {
			out[*f.BomRef] = append(out[*f.BomRef], *f.Result)
		}
	}
	for _, rs := range out {
		sort.Strings(rs)
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestResults(t *testing.T) {
	trRef := trPolicy(t)
	got := resultsByRef(t, cbomkitQuery(t, trRef.Name, exportDir(t, trRef, date))(wrapInput(edgeCBOM(t))))
	for ref, want := range map[string]string{
		"alg-ecdh":     QuantumVulnerable,
		"alg-x25519":   QuantumVulnerable,
		"alg-aes256":   NotApplicable,
		"alg-mlkem768": QuantumSafe,
		"mldsa65":      QuantumSafe,
		"rsa":          QuantumVulnerable, // key length unknown, still vulnerable
		"exotic-sig":   Unknown,
		"exotic-other": Unknown,
		"md5":          QuantumVulnerable,
		"unresolved":   Unknown,
		"key":          Unknown,
		// One result per asset, also with several findings (review-F2-B B15).
		"hybrid":   QuantumSafe,
		"mlkem512": Unknown,
		// Review-F2-B B1 and B11.
		"legacy-ecdh":   QuantumVulnerable,
		"entrust":       QuantumVulnerable,
		"contradiction": Unknown,
		"nested-md5":    QuantumVulnerable,
		"nested-rsa":    QuantumVulnerable,
	} {
		if !reflect.DeepEqual(got[ref], []string{want}) {
			t.Errorf("%s: results %v, want only %s", ref, got[ref], want)
		}
	}
	// Hybrids must never appear as vulnerable, objectionable parameter sets
	// never as plainly safe.
	if contains(got["hybrid"], QuantumVulnerable) || len(got["hybrid"]) == 0 {
		t.Errorf("hybrid: results %v", got["hybrid"])
	}
	if !contains(got["mlkem512"], Unknown) || contains(got["mlkem512"], QuantumVulnerable) {
		t.Errorf("mlkem512: results %v", got["mlkem512"])
	}
	if _, ok := got["lib"]; ok {
		t.Error("finding for a component that is not a cryptographic asset")
	}
}

// Classical asymmetric corpus assets must be quantum-vulnerable and nothing
// else in every policy that reports on them.
func TestCorpusAsymmetricAssets(t *testing.T) {
	t.Parallel()
	boms := cboms(t)
	for _, ref := range policyRefs(t) {
		query := cbomkitQuery(t, ref.Name, exportDir(t, ref, date))
		for name, raw := range boms {
			if name == "edge" {
				continue
			}
			got := resultsByRef(t, query(wrapInput(raw)))
			var bom struct {
				Components []struct {
					BomRef           string `json:"bom-ref"`
					Name             string `json:"name"`
					CryptoProperties struct {
						AlgorithmProperties struct {
							Primitive string `json:"primitive"`
						} `json:"algorithmProperties"`
					} `json:"cryptoProperties"`
				} `json:"components"`
			}
			if err := json.Unmarshal(raw, &bom); err != nil {
				t.Fatal(err)
			}
			for _, c := range bom.Components {
				switch c.CryptoProperties.AlgorithmProperties.Primitive {
				case "signature", "pke", "key-agree":
				default:
					continue
				}
				want := []string{QuantumVulnerable}
				if c.Name == "UNRESOLVED" {
					want = []string{Unknown}
				}
				if rs := got[c.BomRef]; len(rs) > 0 && !reflect.DeepEqual(rs, want) {
					t.Errorf("%s: %s %s: results %v, want %v", ref.Name, name, c.Name, rs, want)
				}
			}
		}
	}
}

// The evaluation date is fixed at export: CBOMkit cannot pass one.
func TestEvaluationDateFixedAtExport(t *testing.T) {
	trRef := trPolicy(t)
	dir := exportDir(t, trRef, "2032-01-01")
	fs, err := decodeResponse(cbomkitQuery(t, trRef.Name, dir)(wrapInput(edgeCBOM(t))))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if *f.Rule == "TR02102-1-CLASSIC-KA" {
			found = true
			if !strings.HasPrefix(*f.Value, "critical; deadline 2031-12-31; evaluated as of 2032-01-01; ") {
				t.Errorf("value after the deadline = %q", *f.Value)
			}
		}
	}
	if !found {
		t.Error("no TR02102-1-CLASSIC-KA finding")
	}
}

func TestExportContents(t *testing.T) {
	for _, ref := range policyRefs(t) {
		a, err := Export(policyRoot, ref, Options{EvaluationDate: date})
		if err != nil {
			t.Fatal(err)
		}
		b, err := Export(policyRoot, ref, Options{EvaluationDate: date})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: Export is not deterministic", ref)
		}
		loaded, err := policy.Load(policyRoot, ref)
		if err != nil {
			t.Fatal(err)
		}
		src, err := readBundle(loaded.Dir)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{ManifestPath, ReadmePath, FindingsPath(ref.Name), AdapterPath(ref.Name)}
		for p, content := range src {
			if strings.HasSuffix(p, ".rego") && !strings.HasSuffix(p, "_test.rego") {
				dst := "pqtrail/" + ref.Name + "/" + p
				want = append(want, dst)
				if !bytes.Equal(a[dst], content) {
					t.Errorf("%s: %s was modified", ref, p)
				}
			}
		}
		sort.Strings(want)
		if got := sortedKeys(a); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: paths %v, want %v", ref, got, want)
		}
		var m struct {
			Revision string `json:"revision"`
		}
		if err := json.Unmarshal(a[ManifestPath], &m); err != nil || m.Revision != loaded.Digest {
			t.Errorf("%s: manifest revision %q, want %s (%v)", ref, m.Revision, loaded.Digest, err)
		}
		// The limitations are readable in the file and as data.
		for _, l := range limitations {
			if n := strings.Count(string(a[AdapterPath(ref.Name)]), l); n != 2 {
				t.Errorf("%s: limitation stated %d times, want 2: %s", ref, n, l)
			}
		}
	}
}

func TestExportRejects(t *testing.T) {
	trRef := trPolicy(t)
	for _, d := range []string{"", "2026-6-1", "2026-02-30", "2026-01-01T00:00:00Z"} {
		if _, err := Export(policyRoot, trRef, Options{EvaluationDate: d}); err == nil {
			t.Errorf("date %q accepted", d)
		}
	}
	if _, err := Export(policyRoot, policy.Ref{Name: trRef.Name, Version: "1999-01"}, Options{EvaluationDate: date}); err == nil {
		t.Error("wrong version accepted")
	}

	const assets = "crypto_assets contains a if some a in input.bom.components\n"
	const helpers = assets + "unresolved(a) if a.name == \"x\"\nis_pq(a) if a.name == \"y\"\nconflicting(a) if a.name == \"w\"\n"
	const good = "package pqtrail.p\n" + helpers + "quantum_vulnerable(a) if a.name == \"z\"\nfindings contains f if some f in input.bom.components\n"
	for name, tc := range map[string]struct{ rego, wantErr string }{
		"good":            {good, ""},
		"no predicates":   {"package pqtrail.p\n" + assets + "findings contains {} if input.bom\n", "unresolved(a)"},
		"no assets":       {strings.Replace(good, assets, "", 1), "crypto_assets"},
		"no conflicting":  {strings.Replace(good, "conflicting(a)", "other(a)", 1), "conflicting(a)"},
		"no vulnerable":   {"package pqtrail.p\n" + helpers + "findings contains {} if input.bom\n", "quantum_vulnerable(a)"},
		"other package":   {strings.Replace(good, "pqtrail.p", "policies", 1), "package is"},
		"reads data.json": {good + "v := data.pqtrail.policy.version\n", "cannot be exported"},
		"imports data":    {strings.Replace(good, "\n", "\nimport data.other\n", 1), "cannot be exported"},
		"does not parse":  {good + "}", "parse"},
		"does not compile": {good + "w if undefined_function(1)\n",
			"does not compile"},
	} {
		root := t.TempDir()
		dir := filepath.Join(root, "p")
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for f, c := range map[string]string{
			dataFile:     `{"pqtrail":{"policy":{"name":"p","version":"1","query":"data.pqtrail.p.findings"}}}`,
			"rules.rego": tc.rego,
		} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := Export(root, policy.Ref{Name: "p", Version: "1"}, Options{EvaluationDate: date})
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
	}
}

func TestWriteDirRefuses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteDir(dir, map[string][]byte{"a.rego": nil}); err == nil {
		t.Error("non-empty directory accepted")
	}
	if err := WriteDir(filepath.Join(t.TempDir(), "o"), map[string][]byte{"../a.rego": nil}); err == nil {
		t.Error("path traversal accepted")
	}
}

// A rule next to findings in the queried package breaks CBOMkit's decoder
// (Map<String, List<OPAFinding>>); the strict decoder must notice.
func TestDecoderRejectsExtraRules(t *testing.T) {
	for _, raw := range []string{
		`{"result":{"findings":[],"evaluation_date":"2026-06-01"}}`,
		`{"result":{"findings":[],"other":[]}}`,
		`{"result":{}}`, `{}`,
		`{"result":{"findings":[{"rule":"r","result":"safe","bom-ref":"b","property":"p","value":"v"}]}}`,
		`{"result":{"findings":[{"rule":"r","result":"na","property":"p","value":"v"}]}}`,
	} {
		if _, err := decodeResponse([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

// opaCLI returns the OPA binary, which `make check` requires as well.
func opaCLI(t *testing.T) string {
	t.Helper()
	opa, err := exec.LookPath("opa")
	if err != nil {
		t.Fatal("opa CLI not installed")
	}
	return opa
}

func TestOPACLI(t *testing.T) {
	opa := opaCLI(t)
	input := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(input, edgeCBOM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ref := range policyRefs(t) {
		dir := exportDir(t, ref, date)
		if out, err := exec.Command(opa, "check", "--strict", "--bundle", dir).CombinedOutput(); err != nil {
			t.Errorf("%s: opa check: %v\n%s", ref, err, out)
		}
		if out, err := exec.Command(opa, "fmt", "--list", "--fail",
			filepath.Join(dir, "policies"), filepath.Join(dir, "pqtrail_cbomkit")).CombinedOutput(); err != nil {
			t.Errorf("%s: generated modules are not opa-formatted: %v\n%s", ref, err, out)
		}
		out, err := exec.Command(opa, "eval", "--format", "raw", "--fail", "--bundle", dir,
			"--input", input, "data.policies."+Name(ref.Name)).Output()
		if err != nil {
			t.Fatalf("%s: opa eval: %v\n%s", ref, err, out)
		}
		got, err := decodeResponse([]byte(`{"result":` + string(out) + "}"))
		if err != nil {
			t.Fatalf("%s: opa eval: %v", ref, err)
		}
		want, err := decodeResponse(cbomkitQuery(t, ref.Name, dir)(wrapInput(edgeCBOM(t))))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: opa eval differs from embedded OPA", ref)
		}
	}
}

// startOPA runs an OPA server on a loopback port and returns its base URL.
func startOPA(t *testing.T, args ...string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// --skip-version-check: the server must not contact the network.
	cmd := exec.Command(opaCLI(t), append([]string{"run", "--server", "--skip-version-check", "--addr", addr}, args...)...)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	exited := make(chan struct{})
	go func() { waitErr = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	base := "http://" + addr
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		select {
		case <-exited:
			t.Fatalf("opa run exited: %v\n%s", waitErr, log.String())
		case <-time.After(50 * time.Millisecond):
		}
		// OPAService.checkHealth
		resp, err := http.Get(base + "/health")
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return base
		}
	}
	t.Fatal("opa run: not healthy in time")
	return ""
}

func send(t *testing.T, method, url, contentType string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

// The exported policies of each profile side by side in a real OPA server,
// asked over HTTP as OPAService.java does. CBOMkit itself is not involved. Two
// versions of one policy have the same name there and need two servers.
func TestOPAServer(t *testing.T) {
	served := map[policy.Ref]bool{}
	for _, spec := range []string{"de-finance@2026-12", "de-finance@2027-01"} {
		p, err := policy.LoadProfile(policyRoot, spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range p.Refs {
			served[ref] = true
		}
		t.Run(spec, func(t *testing.T) { testOPAServer(t, p.Refs) })
	}
	// Versions that no profile uses any more are served alone: one server holds
	// only one version of a policy.
	for _, ref := range policyRefs(t) {
		if !served[ref] {
			t.Run(ref.String(), func(t *testing.T) { testOPAServer(t, []policy.Ref{ref}) })
		}
	}
}

func testOPAServer(t *testing.T, refs []policy.Ref) {
	var dirs, bundleArgs []string
	for _, ref := range refs {
		dir := exportDir(t, ref, date)
		dirs = append(dirs, dir)
		bundleArgs = append(bundleArgs, "--bundle", dir)
	}
	upstream := readFile(t, filepath.Join(upstreamDir, "quantum_safe.rego"))

	check := func(t *testing.T, base string) {
		for i, ref := range refs {
			status, raw := send(t, http.MethodPost, base+"/v1/data/policies/"+Name(ref.Name), "application/json", wrapInput(edgeCBOM(t)))
			if status != http.StatusOK {
				t.Fatalf("%s: HTTP %d: %s", ref, status, raw)
			}
			got, err := decodeResponse(raw)
			if err != nil {
				t.Fatalf("%s: %v", ref, err)
			}
			want, err := decodeResponse(cbomkitQuery(t, ref.Name, dirs[i])(wrapInput(edgeCBOM(t))))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s: server answer differs from embedded OPA", ref)
			}
		}
	}
	upload := func(t *testing.T, base string) (int, []byte) {
		return send(t, http.MethodPut, base+"/v1/policies/quantum_safe", "text/plain", upstream)
	}

	t.Run("bundles", func(t *testing.T) {
		base := startOPA(t, bundleArgs...)
		check(t, base)
		// Documented limitation: OPA refuses uploads into package policies
		// while a bundle owns a path below it.
		if status, raw := upload(t, base); status != http.StatusBadRequest {
			t.Errorf("upload next to bundles: HTTP %d: %s; update the documentation", status, raw)
		}
	})
	t.Run("plain directories with CBOMkit's own policy", func(t *testing.T) {
		base := startOPA(t, dirs...)
		if status, raw := upload(t, base); status != http.StatusOK {
			t.Fatalf("upload quantum_safe: HTTP %d: %s", status, raw)
		}
		check(t, base)
		_, raw := send(t, http.MethodPost, base+"/v1/data/policies/quantum_safe", "application/json", wrapInput(edgeCBOM(t)))
		if !bytes.Contains(raw, []byte(`"asymmetric_quantum_safe"`)) {
			t.Errorf("CBOMkit's own policy does not answer: %.300s", raw)
		}
	})
}

// The generated modules parse as Rego v1 and keep the queried package free
// of anything but findings.
func TestQueriedPackageHoldsOnlyFindings(t *testing.T) {
	trRef := trPolicy(t)
	files, err := Export(policyRoot, trRef, Options{EvaluationDate: date})
	if err != nil {
		t.Fatal(err)
	}
	mod, err := ast.ParseModule("m", string(files[FindingsPath(trRef.Name)]))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range mod.Rules {
		if r.Head.Ref().String() != "findings" && !strings.HasPrefix(r.Head.Ref().String(), "findings[") {
			t.Errorf("rule %s in the queried package", r.Head.Ref())
		}
	}
}
