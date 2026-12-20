package release

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProvenanceBindsCommitAndRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "pqtrail_darwin_arm64.tar.gz")
	if err := os.WriteFile(artifact, []byte("bin"), 0o644); err != nil {
		t.Fatal(err)
	}
	prov := filepath.Join(dir, "provenance.json")
	if err := WriteProvenance(prov, ProvenanceInput{
		Commit:    "abc1234",
		Builder:   "local-snapshot",
		Artifacts: []string{artifact},
	}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProvenance(prov, "abc1234", dir); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProvenance(prov, "fffffff", dir); err == nil {
		t.Fatal("expected commit mismatch")
	}
	if err := os.WriteFile(artifact, []byte("BIN"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProvenance(prov, "abc1234", dir); err == nil {
		t.Fatal("expected digest mismatch")
	}
}

func TestProvenanceRejectsMissingArtifact(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "gone.tar.gz")
	if err := os.WriteFile(artifact, []byte("bin"), 0o644); err != nil {
		t.Fatal(err)
	}
	prov := filepath.Join(dir, "provenance.json")
	if err := WriteProvenance(prov, ProvenanceInput{
		Commit:    "abc1234",
		Builder:   "local-snapshot",
		Artifacts: []string{artifact},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(artifact); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProvenance(prov, "abc1234", dir); err == nil {
		t.Fatal("expected missing artifact")
	}
}
