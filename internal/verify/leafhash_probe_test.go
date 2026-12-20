package verify

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestInclusionPathOmitsStoredHashWhenEnvelopeHashFails(t *testing.T) {
	v, b := f4BundleAndVerifier(t)
	if len(b.Entries) == 0 || len(b.Entries[0].LeafHash) != 32 {
		t.Fatal("f4 bundle has no leaf hash")
	}
	stored := hex.EncodeToString(b.Entries[0].LeafHash)
	b.Entries[0].Envelope.PayloadType = string([]byte{0xff, 0xfe, 'x'})
	if _, err := EnvelopeLeafHash(&b.Entries[0].Envelope); err == nil {
		t.Fatal("crafted envelope still hashed")
	}
	paths := inclusionPaths(v, b)
	if len(paths) == 0 {
		t.Fatal("inclusion paths missing")
	}
	got := paths[0]
	if got.LeafHash == stored {
		t.Fatalf("displayed stored leaf_hash %s after envelope hash failure", stored)
	}
	if got.LeafHash != "" {
		t.Fatalf("leaf hash %q, want empty when the envelope cannot be hashed", got.LeafHash)
	}
	if got.ComputedRoot != "" {
		t.Fatalf("computed root %q from an unhashable envelope", got.ComputedRoot)
	}
}

func TestInclusionPathUsesEnvelopeHashWhenStoredLeafHashDiffers(t *testing.T) {
	v, b := f4BundleAndVerifier(t)
	want, err := EnvelopeLeafHash(&b.Entries[0].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	stored := append([]byte(nil), b.Entries[0].LeafHash...)
	stored[0] ^= 0x01
	b.Entries[0].LeafHash = stored
	paths := inclusionPaths(v, b)
	if len(paths) == 0 {
		t.Fatal("inclusion paths missing")
	}
	got := paths[0].LeafHash
	if got == hex.EncodeToString(stored) {
		t.Fatalf("displayed stored leaf_hash %s", got)
	}
	if got != hex.EncodeToString(want) {
		t.Fatalf("leaf hash %s, want envelope hash %s", got, hex.EncodeToString(want))
	}
}

func f4BundleAndVerifier(t *testing.T) (*Verifier, *Bundle) {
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
	v, err := VerifierFromPEM(
		readDemo(t, dir, "f4-ed25519.pub"),
		readDemo(t, dir, "f4-mldsa65.pub"),
		strings.TrimSpace(readDemo(t, dir, "f4-checkpoint.vkey")),
	)
	if err != nil {
		t.Fatal(err)
	}
	v, err = v.WithWitness(strings.TrimSpace(readDemo(t, dir, "f4-witness.vkey")))
	if err != nil {
		t.Fatal(err)
	}
	return v, b
}
