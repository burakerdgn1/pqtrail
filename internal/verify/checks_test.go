package verify

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	json "encoding/json/v2"
)

func TestVerifyJSONReportsEachCheckOnF4Package(t *testing.T) {
	in := f4Request(t, "f4-package.json", true)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if !got.OK {
		t.Fatalf("f4 package: %s", out)
	}
	want := []string{
		CheckEd25519, CheckMLDSA65, CheckMerkleInclusion, CheckCheckpoint,
		CheckWitnessTime, CheckTrustChain, CheckDecisionValidity,
	}
	if len(got.Checks) != len(want) {
		t.Fatalf("checks %d, want %d: %+v", len(got.Checks), len(want), got.Checks)
	}
	for i, name := range want {
		c := got.Checks[i]
		if c.Name != name {
			t.Fatalf("check %d name %q, want %q", i, c.Name, name)
		}
		unfinished := name == CheckDecisionValidity || name == CheckTrustChain
		if c.Result != CheckPassed && (!unfinished || c.Result != CheckUnchecked) {
			t.Fatalf("%s result %q code %q key %q", name, c.Result, c.Code, c.KeyID)
		}
		if c.Result == CheckPassed && c.Code != "" {
			t.Fatalf("%s passed with code %q", name, c.Code)
		}
		if !unfinished && c.KeyID == "" {
			t.Fatalf("%s missing key identity", name)
		}
	}
	if got.Checks[0].KeyID != "ed25519:6a474592ec8d5df22290473cdfc16125" {
		t.Fatalf("ed25519 key %q", got.Checks[0].KeyID)
	}
	if got.Checks[1].KeyID != "mldsa65:a0a8ad3e88e99e98c67d401b56b5030e" {
		t.Fatalf("ml-dsa-65 key %q", got.Checks[1].KeyID)
	}
	if got.Checks[4].KeyID != "witness.example/w1" {
		t.Fatalf("witness key %q", got.Checks[4].KeyID)
	}
	trust := checkNamed(t, got.Checks, CheckTrustChain)
	if trust.Result != CheckUnchecked {
		t.Fatalf("trust-chain %+v, want unchecked until the chain signatures are verified", trust)
	}
	if len(got.Inclusion) == 0 {
		t.Fatal("inclusion paths missing")
	}
	p := got.Inclusion[0]
	if p.Entry != EntryCBOM || p.TreeSize == 0 || p.LeafHash == "" || p.ComputedRoot == "" || p.CheckpointRoot == "" {
		t.Fatalf("inclusion %+v", p)
	}
	if p.ComputedRoot != p.CheckpointRoot {
		t.Fatalf("computed root %s != checkpoint %s", p.ComputedRoot, p.CheckpointRoot)
	}
	if _, err := hex.DecodeString(p.LeafHash); err != nil {
		t.Fatalf("leaf hash: %v", err)
	}
	for _, sib := range p.Siblings {
		if len(sib) != 64 {
			t.Fatalf("sibling %q", sib)
		}
	}
}

func TestVerifyJSONSeparatesBrokenSignatureFromOtherChecks(t *testing.T) {
	in := demoRequest(t, "corrupt-signature.json", false)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("corrupt signature accepted: %s", out)
	}
	ed := checkNamed(t, got.Checks, CheckEd25519)
	ml := checkNamed(t, got.Checks, CheckMLDSA65)
	if ed.Result != CheckFailed && ml.Result != CheckFailed {
		t.Fatalf("neither signature check failed: %+v", got.Checks)
	}
	failed := ed
	if ml.Result == CheckFailed {
		failed = ml
	}
	if failed.Code != ErrBadSignature.Error() && failed.Code != ErrMissingSignature.Error() {
		t.Fatalf("signature code %q", failed.Code)
	}
	if failed.KeyID == "" {
		t.Fatal("failed signature check has no key identity")
	}
	merkle := checkNamed(t, got.Checks, CheckMerkleInclusion)
	if merkle.Result == CheckFailed && merkle.Code == failed.Code {
		t.Fatalf("merkle reused the signature error: %+v", merkle)
	}
}

func TestVerifyJSONMarksBrokenInclusion(t *testing.T) {
	in := demoRequest(t, "corrupt-inclusion.json", false)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("corrupt inclusion accepted: %s", out)
	}
	merkle := checkNamed(t, got.Checks, CheckMerkleInclusion)
	if merkle.Result != CheckFailed || merkle.Code != ErrInclusionProof.Error() {
		t.Fatalf("merkle %+v\n%s", merkle, out)
	}
	ed := checkNamed(t, got.Checks, CheckEd25519)
	if ed.Result != CheckPassed {
		t.Fatalf("ed25519 should still pass on inclusion corruption: %+v", ed)
	}
}

func TestVerifyJSONWitnessTimeUncheckedWithoutWitness(t *testing.T) {
	in := demoRequest(t, "unwitnessed-package.json", false)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if !got.OK {
		t.Fatalf("valid sample: %s", out)
	}
	w := checkNamed(t, got.Checks, CheckWitnessTime)
	if w.Result != CheckUnchecked {
		t.Fatalf("witness time %+v, want unchecked when no witness key was given", w)
	}
}

func TestVerifyJSONInvalidKeysLeaveTrustChainUnchecked(t *testing.T) {
	in := f4Request(t, "f4-package.json", true)
	var req map[string]any
	if err := json.Unmarshal(in, &req); err != nil {
		t.Fatal(err)
	}
	req["ed25519"] = "not-a-pem"
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	out := VerifyJSON(raw)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("invalid key accepted: %s", out)
	}
	for _, c := range got.Checks {
		if c.Result != CheckUnchecked {
			t.Fatalf("%s result %q, want unchecked after key parse failure\n%s", c.Name, c.Result, out)
		}
	}
}

func TestVerifyJSONCorruptSignatureDoesNotPassTrustChain(t *testing.T) {
	in := demoRequest(t, "corrupt-signature.json", false)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("corrupt signature accepted: %s", out)
	}
	trust := checkNamed(t, got.Checks, CheckTrustChain)
	if trust.Result == CheckPassed {
		t.Fatalf("trust-chain passed without chain verification: %+v\n%s", trust, out)
	}
}

func TestVerifyJSONMalformedInputLeavesChecksUnchecked(t *testing.T) {
	out := VerifyJSON([]byte(`{`))
	got := decodeChecks(t, out)
	if got.OK || len(got.Checks) != 7 {
		t.Fatalf("malformed: %s", out)
	}
	for _, c := range got.Checks {
		if c.Result != CheckUnchecked {
			t.Fatalf("%s result %q, want unchecked", c.Name, c.Result)
		}
	}
}

type checkJSON struct {
	OK        bool            `json:"ok"`
	Checks    []Check         `json:"checks"`
	Inclusion []InclusionPath `json:"inclusion"`
}

func decodeChecks(t *testing.T, raw []byte) checkJSON {
	t.Helper()
	var got checkJSON
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return got
}

func checkNamed(t *testing.T, checks []Check, name string) Check {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing check %s in %+v", name, checks)
	return Check{}
}

func f4Request(t *testing.T, pkgName string, withWitness bool) []byte {
	t.Helper()
	dir := demoDir(t)
	witnesses := []string{}
	if withWitness {
		witnesses = []string{strings.TrimSpace(readDemo(t, dir, "f4-witness.vkey"))}
	}
	return marshalRequest(t, readDemo(t, dir, pkgName),
		readDemo(t, dir, "f4-ed25519.pub"),
		readDemo(t, dir, "f4-mldsa65.pub"),
		strings.TrimSpace(readDemo(t, dir, "f4-checkpoint.vkey")),
		witnesses,
		strings.TrimSpace(readDemo(t, dir, "f4-trust-root")),
	)
}

func demoRequest(t *testing.T, pkgName string, withWitness bool) []byte {
	t.Helper()
	dir := demoDir(t)
	root := strings.TrimSpace(readDemo(t, dir, "trust-root"))
	_ = withWitness
	return marshalRequest(t, readDemo(t, dir, pkgName),
		readDemo(t, dir, "ed25519.pub"),
		readDemo(t, dir, "mldsa65.pub"),
		strings.TrimSpace(readDemo(t, dir, "checkpoint.vkey")),
		[]string{},
		root,
	)
}

func marshalRequest(t *testing.T, pkg string, ed, ml, vkey string, witnesses []string, root string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"package":     string(pkg),
		"ed25519":     ed,
		"mldsa65":     ml,
		"checkpoint":  vkey,
		"witnesses":   witnesses,
		"trustRoot":   root,
		"allowLegacy": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func demoDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(wd, "..", "..", "demo", "wasm-verify")
}

func readDemo(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- demo fixture under the module.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckNamesAreStable(t *testing.T) {
	if CheckEd25519 != "ed25519" || CheckMLDSA65 != "ml-dsa-65" || CheckMerkleInclusion != "merkle-inclusion" {
		t.Fatal("check names drifted")
	}
	if !bytes.Contains([]byte(CheckPassed+CheckFailed+CheckUnchecked), []byte("passed")) {
		t.Fatal("result tokens")
	}
}

func TestVerifyJSONLeafHashMismatchFailsMerkle(t *testing.T) {
	pkg := mutateF4Envelope(t)
	in := marshalRequest(t, pkg,
		readDemo(t, demoDir(t), "f4-ed25519.pub"),
		readDemo(t, demoDir(t), "f4-mldsa65.pub"),
		strings.TrimSpace(readDemo(t, demoDir(t), "f4-checkpoint.vkey")),
		[]string{strings.TrimSpace(readDemo(t, demoDir(t), "f4-witness.vkey"))},
		strings.TrimSpace(readDemo(t, demoDir(t), "f4-trust-root")),
	)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("mutated envelope accepted: %s", out)
	}
	merkle := checkNamed(t, got.Checks, CheckMerkleInclusion)
	if merkle.Result != CheckFailed {
		t.Fatalf("merkle %+v, want failed when the envelope no longer matches leaf_hash\n%s", merkle, out)
	}
	if merkle.Code != ErrLeafHashMismatch.Error() {
		t.Fatalf("merkle code %q, want %q\n%s", merkle.Code, ErrLeafHashMismatch.Error(), out)
	}
}

func TestVerifyJSONBrokenCheckpointDoesNotPassMerkle(t *testing.T) {
	pkg := mutateF4Checkpoint(t)
	in := marshalRequest(t, pkg,
		readDemo(t, demoDir(t), "f4-ed25519.pub"),
		readDemo(t, demoDir(t), "f4-mldsa65.pub"),
		strings.TrimSpace(readDemo(t, demoDir(t), "f4-checkpoint.vkey")),
		[]string{strings.TrimSpace(readDemo(t, demoDir(t), "f4-witness.vkey"))},
		strings.TrimSpace(readDemo(t, demoDir(t), "f4-trust-root")),
	)
	out := VerifyJSON(in)
	got := decodeChecks(t, out)
	if got.OK {
		t.Fatalf("broken checkpoint accepted: %s", out)
	}
	cp := checkNamed(t, got.Checks, CheckCheckpoint)
	if cp.Result != CheckFailed {
		t.Fatalf("checkpoint %+v, want failed\n%s", cp, out)
	}
	merkle := checkNamed(t, got.Checks, CheckMerkleInclusion)
	if merkle.Result == CheckPassed {
		t.Fatalf("merkle passed against an unsigned checkpoint root\n%s", out)
	}
}

func mutateF4Envelope(t *testing.T) string {
	t.Helper()
	return mutateF4Package(t, func(b *Bundle) {
		if len(b.Entries) == 0 || len(b.Entries[0].Envelope.Payload) == 0 {
			t.Fatal("f4 bundle has no payload")
		}
		b.Entries[0].Envelope.Payload[0] ^= 0x01
	})
}

func mutateF4Checkpoint(t *testing.T) string {
	t.Helper()
	return mutateF4Package(t, func(b *Bundle) {
		raw := []byte(b.Checkpoint)
		if len(raw) < 8 {
			t.Fatal("checkpoint too short")
		}
		raw[len(raw)-2] ^= 0x01
		b.Checkpoint = string(raw)
	})
}

func mutateF4Package(t *testing.T, edit func(*Bundle)) string {
	t.Helper()
	dir := demoDir(t)
	pkg, err := ParsePackage([]byte(readDemo(t, dir, "f4-package.json")))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle([]byte(pkg.Bundle))
	if err != nil {
		t.Fatal(err)
	}
	edit(b)
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pkg.Bundle = string(raw)
	out, err := pkg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
