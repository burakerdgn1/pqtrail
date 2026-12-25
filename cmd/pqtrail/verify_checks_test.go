package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/verify"
)

func TestVerifyCLIPrintsEachCheck(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code != 0 {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
	for _, name := range []string{"ed25519", "ml-dsa-65", "merkle-inclusion", "checkpoint", "witness-time", "trust-chain", "decision-validity"} {
		want := "check " + name + " passed"
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "key=ed25519:6a474592ec8d5df22290473cdfc16125") {
		t.Fatalf("missing ed25519 key identity:\n%s", out)
	}
	if !strings.Contains(out, "key=witness.example/w1") {
		t.Fatalf("missing witness identity:\n%s", out)
	}
	assertCLIInclusionPath(t, out)
	if strings.Contains(out, "key=approval.Evaluate") {
		t.Fatalf("decision-validity still uses the function name as keyId:\n%s", out)
	}
}

func TestVerifyCLIRevokedDecisionIsNotPassed(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "after-revoke", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code != 1 {
		t.Fatalf("verify revoked: exit %d, want 1: %s %s", code, out, errs)
	}
	if !strings.Contains(out, "check decision-validity failed") {
		t.Fatalf("revoked decision reported as passed:\n%s", out)
	}
	if strings.Contains(out, "check decision-validity passed") {
		t.Fatalf("revoked decision still passed:\n%s", out)
	}
	if strings.Contains(out, "key=approval.Evaluate") {
		t.Fatalf("failed decision-validity still uses the function name as keyId:\n%s", out)
	}
	assertCLIInclusionPath(t, out)
}

func TestVerifyCLILegacyFailurePrintsChecks(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "npm-2026-12-17")
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", filepath.Join(demo, "trusted-keys"),
	)
	if code == 0 {
		t.Fatalf("legacy bundle accepted without --allow-legacy: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	assertCLICheck(t, out, "checkpoint", "failed")
	assertCLICheck(t, out, "merkle-inclusion", "unchecked")
	assertCLICheck(t, out, "trust-chain", "unchecked")
	assertCLICheck(t, out, "decision-validity", "unchecked")
	if strings.Contains(out, "check checkpoint passed") {
		t.Fatalf("legacy checkpoint reported as passed:\n%s", out)
	}
}

func TestVerifyCLILeafHashMismatchFailsMerkle(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	bundle := mutateBundleEnvelope(t, filepath.Join(demo, "out", "bundle.json"))
	code, out, errs := runCmd(t,
		"verify", bundle,
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code == 0 {
		t.Fatalf("mutated envelope accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	if !strings.Contains(out, "check merkle-inclusion failed") {
		t.Fatalf("merkle stayed passed after envelope/leaf mismatch:\n%s\n%s", out, errs)
	}
	assertCLIInclusionPath(t, out)
}

func TestVerifyCLIPolicyMismatchDoesNotFailTrustChain(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	policyRoot := copyPolicyRoot(t, filepath.Join(root, "policy"))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", policyRoot,
	)
	if code == 0 {
		t.Fatalf("policy mismatch accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	if !strings.Contains(out, "check trust-chain passed") {
		t.Fatalf("policy mismatch did not leave trust-chain passed:\n%s\n%s", out, errs)
	}
	if strings.Contains(out, "check trust-chain failed") {
		t.Fatalf("policy mismatch reported as a trust-chain break:\n%s\n%s", out, errs)
	}
	if !strings.Contains(out, "check decision-validity failed") {
		t.Fatalf("policy mismatch did not fail decision-validity:\n%s\n%s", out, errs)
	}
	if strings.Contains(out, "key=approval.Evaluate") {
		t.Fatalf("failed decision-validity still uses the function name as keyId:\n%s", out)
	}
}

func TestVerifyCLIUnknownSignaturePrintsChecks(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code == 0 {
		t.Fatalf("unknown witness line accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	assertCLICheck(t, out, "checkpoint", "failed")
	assertCLICheck(t, out, "merkle-inclusion", "unchecked")
	assertCLICheck(t, out, "ed25519", "passed")
	assertCLICheck(t, out, "ml-dsa-65", "passed")
	assertCLICheck(t, out, "trust-chain", "unchecked")
	assertCLICheck(t, out, "decision-validity", "unchecked")
	if strings.Contains(out, "check checkpoint passed") {
		t.Fatalf("unknown checkpoint signature reported as passed:\n%s", out)
	}
	if strings.Contains(out, "path ") {
		t.Fatalf("nil inclusion paths still printed a path summary:\n%s", out)
	}
}

func TestVerifyCLICheckedEvaluationPrintsChecks(t *testing.T) {
	e := newEnv(t)
	e.scan()
	code, out, errs := e.verify(e.forge("forged-eval.json", func(a arts, _ *cbp, _ *evp) {
		a["evaluation"] = []byte("garbage")
	}))
	if code == 0 {
		t.Fatalf("garbage evaluation artifact accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	assertCLIInclusionPath(t, out)
}

func TestVerifyCLIMaxAgePrintsChecks(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
		"--max-age", "1ns",
	)
	if code == 0 {
		t.Fatalf("stale witness accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	assertCLICheck(t, out, "ed25519", "passed")
	assertCLICheck(t, out, "ml-dsa-65", "passed")
	assertCLICheck(t, out, "merkle-inclusion", "passed")
	assertCLICheck(t, out, "checkpoint", "passed")
	assertCLICheck(t, out, "witness-time", "passed")
	assertCLICheck(t, out, "trust-chain", "unchecked")
	assertCLICheck(t, out, "decision-validity", "unchecked")
	if strings.Contains(out, "check trust-chain passed") || strings.Contains(out, "check decision-validity passed") {
		t.Fatalf("max-age failure marked unfinished decision checks as passed:\n%s", out)
	}
}

func TestVerifyCLIExpectTargetPrintsChecks(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
		"--expect-target", "other-target",
	)
	if code == 0 {
		t.Fatalf("wrong target accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	assertCLICheck(t, out, "ed25519", "passed")
	assertCLICheck(t, out, "ml-dsa-65", "passed")
	assertCLICheck(t, out, "merkle-inclusion", "passed")
	assertCLICheck(t, out, "checkpoint", "passed")
	assertCLICheck(t, out, "witness-time", "passed")
	assertCLICheck(t, out, "trust-chain", "unchecked")
	assertCLICheck(t, out, "decision-validity", "unchecked")
	if strings.Contains(out, "check trust-chain passed") || strings.Contains(out, "check decision-validity passed") {
		t.Fatalf("expect-target failure marked unfinished decision checks as passed:\n%s", out)
	}
}

func TestVerifyCLIWrongTrustRootFailsTrustChain(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "out", "bundle.json"),
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code == 0 {
		t.Fatalf("wrong trust root accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	if !strings.Contains(out, "check trust-chain failed") {
		t.Fatalf("wrong trust root did not fail trust-chain:\n%s\n%s", out, errs)
	}
	if strings.Contains(out, "check trust-chain passed") {
		t.Fatalf("wrong trust root still passed trust-chain:\n%s\n%s", out, errs)
	}
}

func TestVerifyCLICorruptSignatureFailsEd25519(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	keys := t.TempDir()
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(root, "demo", "wasm-verify", "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	trustRoot := strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root")))
	bundle := mutateBundleSignature(t, filepath.Join(demo, "out", "bundle.json"))
	code, out, errs := runCmd(t,
		"verify", bundle,
		"--log", filepath.Join(demo, "log"),
		"--keys", keys,
		"--witness", filepath.Join(root, "demo", "wasm-verify", "f4-witness.vkey"),
		"--trust-root", trustRoot,
		"--policy-root", filepath.Join(root, "policy"),
	)
	if code == 0 {
		t.Fatalf("corrupt signature accepted: %s %s", out, errs)
	}
	assertCLIChecksPrinted(t, out)
	if !strings.Contains(out, "check ed25519 failed") && !strings.Contains(out, "check ml-dsa-65 failed") {
		t.Fatalf("neither signature check failed:\n%s\n%s", out, errs)
	}
}

func assertCLIInclusionPath(t *testing.T, out string) {
	t.Helper()
	if !strings.Contains(out, "path ") {
		t.Fatalf("missing inclusion path summary in:\n%s", out)
	}
	for _, field := range []string{"leafIndex=", "treeSize=", "leafHash=", "computedRoot=", "checkpointRoot="} {
		if !strings.Contains(out, field) {
			t.Fatalf("missing inclusion path field %s in:\n%s", field, out)
		}
	}
}

func assertCLIChecksPrinted(t *testing.T, out string) {
	t.Helper()
	for _, name := range []string{"ed25519", "ml-dsa-65", "merkle-inclusion", "checkpoint", "witness-time", "trust-chain", "decision-validity"} {
		if !strings.Contains(out, "check "+name+" ") {
			t.Fatalf("missing check line %s in:\n%s", name, out)
		}
	}
}

func assertCLICheck(t *testing.T, out, name, result string) {
	t.Helper()
	want := "check " + name + " " + result
	if !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
}

func mutateBundleEnvelope(t *testing.T, src string) string {
	t.Helper()
	return mutateBundle(t, src, func(b *verify.Bundle) {
		if len(b.Entries) == 0 || len(b.Entries[0].Envelope.Payload) == 0 {
			t.Fatal("bundle has no payload")
		}
		b.Entries[0].Envelope.Payload[0] ^= 0x01
	})
}

func mutateBundleSignature(t *testing.T, src string) string {
	t.Helper()
	return mutateBundle(t, src, func(b *verify.Bundle) {
		if len(b.Entries) == 0 || len(b.Entries[0].Envelope.Signatures) == 0 || len(b.Entries[0].Envelope.Signatures[0].Sig) == 0 {
			t.Fatal("bundle has no signature")
		}
		b.Entries[0].Envelope.Signatures[0].Sig[0] ^= 0x01
	})
}

func mutateBundle(t *testing.T, src string, edit func(*verify.Bundle)) string {
	t.Helper()
	raw, err := os.ReadFile(src) // #nosec G304 -- committed demo bundle.
	if err != nil {
		t.Fatal(err)
	}
	b, err := verify.ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	edit(b)
	out, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func copyPolicyRoot(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(path) // #nosec G304 G122 -- policy pack copied into a test directory.
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".rego") {
			b = append(b, '\n')
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func copyPub(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src) // #nosec G304 -- committed demo public key.
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readPub(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- committed demo trust root.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
