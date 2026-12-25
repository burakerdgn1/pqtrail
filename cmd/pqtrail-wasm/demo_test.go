package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/approval"
	"pqtrail/internal/verify"
)

func TestDemoCorruptSamples(t *testing.T) {
	native, wasm := verifierBins(t)
	dir := filepath.Join(moduleRoot(t), "demo", "wasm-verify")
	keys := demoKeys(t, dir)
	root := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "trust-root"))))
	cases := []struct {
		file string
		code string
	}{
		{"corrupt-artifact.json", verify.ErrArtifactDigest.Error()},
		{"corrupt-expiry.json", approval.ErrBadSignature.Error()},
		{"corrupt-signature.json", verify.ErrBadSignature.Error()},
		{"corrupt-inclusion.json", verify.ErrInclusionProof.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			pkg := readFile(t, filepath.Join(dir, tc.file))
			parsed, err := verify.ParsePackage(pkg)
			if err != nil {
				t.Fatalf("ParsePackage: %v", err)
			}
			if _, err := verify.ParseBundle([]byte(parsed.Bundle)); err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			in := demoRequest(t, string(pkg), keys, root, nil)
			nativeOut := runJSON(t, native, in)
			wasmOut := runJSON(t, wasm, in)
			if !bytes.Equal(nativeOut, wasmOut) {
				t.Fatalf("native and wasm differ\nnative %s\nwasm %s", nativeOut, wasmOut)
			}
			got := decodeOut(t, nativeOut)
			if got.OK || got.Code != tc.code {
				t.Fatalf("code %q ok %v, want %q\n%s", got.Code, got.OK, tc.code, nativeOut)
			}
			assertSevenChecks(t, nativeOut, false)
			assertTrustChainNotPassed(t, nativeOut)
			assertCorruptCheck(t, nativeOut, tc.file)
		})
	}
}

func TestF4DemoPackage(t *testing.T) {
	native, wasm := verifierBins(t)
	dir := filepath.Join(moduleRoot(t), "demo", "wasm-verify")
	keys := demoKeySet{
		ed:   string(readFile(t, filepath.Join(dir, "f4-ed25519.pub"))),
		ml:   string(readFile(t, filepath.Join(dir, "f4-mldsa65.pub"))),
		vkey: strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-checkpoint.vkey")))),
	}
	root := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-trust-root"))))
	witness := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-witness.vkey"))))
	pkg := readFile(t, filepath.Join(dir, "f4-package.json"))
	in := demoRequest(t, string(pkg), keys, root, []string{witness})
	nativeOut := runJSON(t, native, in)
	wasmOut := runJSON(t, wasm, in)
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatalf("native and wasm differ\nnative %s\nwasm %s", nativeOut, wasmOut)
	}
	got := decodeOut(t, nativeOut)
	if !got.OK || got.Time == "" || got.Statements < 3 || got.Decisions != len(got.DecisionResults) || len(got.DecisionResults) == 0 {
		t.Fatalf("f4 package: %+v\n%s", got, nativeOut)
	}
	assertSevenChecks(t, nativeOut, true)
	assertDecisionIdentity(t, nativeOut)
	assertDecisionValidityKey(t, nativeOut)
	for _, d := range got.DecisionResults {
		if !d.Valid || d.Reason != "" {
			t.Fatalf("decision %+v, want valid with an empty reason", d)
		}
	}
}

// The page's first sample: a test witness dates it and the decision is valid.
// Its corrupted copy fails with the same witness key.
func TestWitnessedDemoSamples(t *testing.T) {
	native, wasm := verifierBins(t)
	dir := filepath.Join(moduleRoot(t), "demo", "wasm-verify")
	keys := demoKeys(t, dir)
	root := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "trust-root"))))
	witness := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "witness.vkey"))))
	pkg := string(readFile(t, filepath.Join(dir, "valid-package.json")))
	valid, _ := assertSameCode(t, native, wasm, demoRequest(t, pkg, keys, root, []string{witness}), "", true)
	assertSevenChecks(t, valid, true)
	wantWASMDecision(t, valid, true, "")
	// Without the witness key the package is rejected: its checkpoint carries a
	// line by an unknown signer (ADR 0010).
	if got := decodeOut(t, runJSON(t, native, demoRequest(t, pkg, keys, root, nil))); got.OK {
		t.Fatalf("witnessed package accepted without its witness key: %+v", got)
	}

	in := demoRequest(t, string(readFile(t, filepath.Join(dir, "corrupt-package.json"))), keys, root, []string{witness})
	bad := runJSON(t, native, in)
	if !bytes.Equal(bad, runJSON(t, wasm, in)) {
		t.Fatalf("native and wasm differ on %s", bad)
	}
	if got := decodeOut(t, bad); got.OK || got.Code != verify.ErrArtifactDigest.Error() {
		t.Fatalf("corrupt package: %s", bad)
	}
}

func TestValidSampleHasNoWitnessTime(t *testing.T) {
	native, wasm := verifierBins(t)
	dir := filepath.Join(moduleRoot(t), "demo", "wasm-verify")
	keys := demoKeys(t, dir)
	root := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "trust-root"))))
	pkg := readFile(t, filepath.Join(dir, "unwitnessed-package.json"))
	in := demoRequest(t, string(pkg), keys, root, nil)
	nativeOut := runJSON(t, native, in)
	wasmOut := runJSON(t, wasm, in)
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatalf("native and wasm differ\nnative %s\nwasm %s", nativeOut, wasmOut)
	}
	got := decodeOut(t, nativeOut)
	if !got.OK || got.Time != "" || got.Statements < 2 || got.Decisions != len(got.DecisionResults) || len(got.DecisionResults) != 1 {
		t.Fatalf("valid sample: %+v\n%s", got, nativeOut)
	}
	assertDecisionIdentity(t, nativeOut)
	for _, d := range got.DecisionResults {
		if d.Valid || d.Reason != verify.ErrDecisionNotWitnessed.Error() {
			t.Fatalf("decision %+v, want valid false and %q", d, verify.ErrDecisionNotWitnessed)
		}
	}
	assertCheckResult(t, nativeOut, verify.CheckWitnessTime, verify.CheckUnchecked)
	assertCheckResult(t, nativeOut, verify.CheckDecisionValidity, verify.CheckFailed)
	assertCheckResult(t, nativeOut, verify.CheckTrustChain, verify.CheckPassed)
	assertDecisionValidityKey(t, nativeOut)
}

type demoKeySet struct{ ed, ml, vkey string }

func demoKeys(t *testing.T, dir string) demoKeySet {
	t.Helper()
	return demoKeySet{
		ed:   string(readFile(t, filepath.Join(dir, "ed25519.pub"))),
		ml:   string(readFile(t, filepath.Join(dir, "mldsa65.pub"))),
		vkey: strings.TrimSpace(string(readFile(t, filepath.Join(dir, "checkpoint.vkey")))),
	}
}

func demoRequest(t *testing.T, pkg string, keys demoKeySet, trustRoot string, witnesses []string) []byte {
	t.Helper()
	if witnesses == nil {
		witnesses = []string{}
	}
	raw, err := json.Marshal(map[string]any{
		"package":     pkg,
		"ed25519":     keys.ed,
		"mldsa65":     keys.ml,
		"checkpoint":  keys.vkey,
		"witnesses":   witnesses,
		"trustRoot":   trustRoot,
		"allowLegacy": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- path is a demo sample or a temp file this test created.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type wasmOut struct {
	OK              bool   `json:"ok"`
	Time            string `json:"time"`
	Decisions       int    `json:"decisions"`
	Statements      int    `json:"statements"`
	Code            string `json:"code"`
	DecisionResults []struct {
		ID          string `json:"id"`
		Kind        string `json:"kind"`
		Fingerprint string `json:"fingerprint"`
		Valid       bool   `json:"valid"`
		Reason      string `json:"reason"`
		Note        string `json:"note"`
	} `json:"decisionResults"`
	Checks []verify.Check `json:"checks"`
}

func assertSevenChecks(t *testing.T, raw []byte, wantOK bool) {
	t.Helper()
	got := decodeOut(t, raw)
	if len(got.Checks) != 7 {
		t.Fatalf("checks %d, want 7\n%s", len(got.Checks), raw)
	}
	seen := map[string]verify.Check{}
	for _, c := range got.Checks {
		if c.Name == "" || c.Result == "" {
			t.Fatalf("incomplete check %+v", c)
		}
		seen[c.Name] = c
	}
	for _, name := range []string{
		verify.CheckEd25519, verify.CheckMLDSA65, verify.CheckMerkleInclusion, verify.CheckCheckpoint,
		verify.CheckWitnessTime, verify.CheckTrustChain, verify.CheckDecisionValidity,
	} {
		if _, ok := seen[name]; !ok {
			t.Fatalf("missing check %s\n%s", name, raw)
		}
	}
	if wantOK {
		for _, name := range []string{verify.CheckEd25519, verify.CheckMLDSA65, verify.CheckMerkleInclusion, verify.CheckCheckpoint, verify.CheckWitnessTime, verify.CheckTrustChain, verify.CheckDecisionValidity} {
			c := seen[name]
			if c.Result != verify.CheckPassed || c.KeyID == "" || c.Code != "" {
				t.Fatalf("f4 check %+v", c)
			}
		}
	}
}

func assertCorruptCheck(t *testing.T, raw []byte, file string) {
	t.Helper()
	switch file {
	case "corrupt-signature.json":
		got := decodeOut(t, raw)
		ed, ml := checkByName(t, got, verify.CheckEd25519), checkByName(t, got, verify.CheckMLDSA65)
		if ed.Result != verify.CheckFailed && ml.Result != verify.CheckFailed {
			t.Fatalf("corrupt signature left both signature checks unfailed\n%s", raw)
		}
		if checkByName(t, got, verify.CheckMerkleInclusion).Result == verify.CheckFailed &&
			checkByName(t, got, verify.CheckEd25519).Result != verify.CheckFailed &&
			checkByName(t, got, verify.CheckMLDSA65).Result != verify.CheckFailed {
			t.Fatalf("merkle failed without a signature failure\n%s", raw)
		}
	case "corrupt-inclusion.json":
		assertCheckResult(t, raw, verify.CheckMerkleInclusion, verify.CheckFailed)
		assertCheckResult(t, raw, verify.CheckEd25519, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckMLDSA65, verify.CheckPassed)
	case "corrupt-artifact.json":
		assertCheckResult(t, raw, verify.CheckEd25519, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckMLDSA65, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckMerkleInclusion, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckCheckpoint, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckTrustChain, verify.CheckUnchecked)
		assertCheckResult(t, raw, verify.CheckDecisionValidity, verify.CheckUnchecked)
	case "corrupt-expiry.json":
		assertCheckResult(t, raw, verify.CheckEd25519, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckMLDSA65, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckMerkleInclusion, verify.CheckPassed)
		assertCheckResult(t, raw, verify.CheckDecisionValidity, verify.CheckFailed)
		if checkByName(t, decodeOut(t, raw), verify.CheckTrustChain).Result == verify.CheckPassed {
			t.Fatalf("corrupt expiry left trust-chain passed without a finished decision check\n%s", raw)
		}
	}
}

func checkByName(t *testing.T, got wasmOut, name string) verify.Check {
	t.Helper()
	for _, c := range got.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing check %s", name)
	return verify.Check{}
}

func assertTrustChainNotPassed(t *testing.T, raw []byte) {
	t.Helper()
	got := decodeOut(t, raw)
	for _, c := range got.Checks {
		if c.Name == verify.CheckTrustChain && c.Result == verify.CheckPassed {
			t.Fatalf("trust-chain passed on a failed package\n%s", raw)
		}
	}
}

func assertCheckResult(t *testing.T, raw []byte, name, result string) {
	t.Helper()
	got := decodeOut(t, raw)
	for _, c := range got.Checks {
		if c.Name == name {
			if c.Result != result {
				t.Fatalf("%s result %q, want %q\n%s", name, c.Result, result, raw)
			}
			return
		}
	}
	t.Fatalf("missing check %s\n%s", name, raw)
}

func assertDecisionValidityKey(t *testing.T, raw []byte) {
	t.Helper()
	got := decodeOut(t, raw)
	c := checkByName(t, got, verify.CheckDecisionValidity)
	if c.KeyID == "approval.Evaluate" {
		t.Fatalf("decision-validity keyId is the function name\n%s", raw)
	}
	if len(got.DecisionResults) > 0 && got.DecisionResults[0].ID != "" && c.KeyID != got.DecisionResults[0].ID && c.KeyID != "" {
		// A request digest or approver key is acceptable; a function name is not.
		if !strings.HasPrefix(c.KeyID, "sha256:") && !strings.Contains(c.KeyID, ":") {
			t.Fatalf("decision-validity keyId %q is neither a request digest nor an approver key\n%s", c.KeyID, raw)
		}
	}
}

func assertDecisionIdentity(t *testing.T, raw []byte) {
	t.Helper()
	var doc struct {
		DecisionResults []map[string]json.RawMessage `json:"decisionResults"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("result %q: %v", raw, err)
	}
	if len(doc.DecisionResults) == 0 {
		t.Fatal("no decision results")
	}
	for i, r := range doc.DecisionResults {
		for _, key := range []string{"id", "kind", "fingerprint", "valid", "reason"} {
			if _, ok := r[key]; !ok {
				t.Fatalf("result %d missing %s\n%s", i, key, raw)
			}
		}
		var id, kind string
		if err := json.Unmarshal(r["id"], &id); err != nil || id == "" {
			t.Fatalf("result %d id %s", i, r["id"])
		}
		if err := json.Unmarshal(r["kind"], &kind); err != nil || (kind != approval.KindRiskAcceptance && kind != approval.KindAction) {
			t.Fatalf("result %d kind %s", i, r["kind"])
		}
		var fp string
		if err := json.Unmarshal(r["fingerprint"], &fp); err != nil {
			t.Fatalf("result %d fingerprint: %v", i, err)
		}
	}
}

func decodeOut(t *testing.T, raw []byte) wasmOut {
	t.Helper()
	var got wasmOut
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("result %q: %v", raw, err)
	}
	return got
}
