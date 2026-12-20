package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pqtrail/internal/evidence"
)

func TestGenerateApproverKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %04o, want 0700", st.Mode().Perm())
	}
	wantMode := map[string]os.FileMode{
		evidence.Ed25519KeyFile: 0o600,
		evidence.MLDSA65KeyFile: 0o600,
		evidence.Ed25519PubFile: 0o644,
		evidence.MLDSA65PubFile: 0o644,
	}
	for name, mode := range wantMode {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s mode %04o, want %04o", name, st.Mode().Perm(), mode)
		}
	}
	for _, name := range []string{evidence.CheckpointKeyFile, evidence.CheckpointVKey} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s should not be written", name)
		}
	}

	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := mustRead(t, filepath.Join(dir, evidence.Ed25519KeyFile))
	edBlock, rest := pem.Decode(edPEM)
	if edBlock == nil || edBlock.Type != "PRIVATE KEY" || len(rest) != 0 {
		t.Fatal("ed25519 private PEM type")
	}
	edPubPEM := mustRead(t, filepath.Join(dir, evidence.Ed25519PubFile))
	edPubBlock, rest := pem.Decode(edPubPEM)
	if edPubBlock == nil || edPubBlock.Type != "PUBLIC KEY" || len(rest) != 0 {
		t.Fatal("ed25519 public PEM type")
	}
	pub, err := x509.ParsePKIXPublicKey(edPubBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok || len(ed) != ed25519.PublicKeySize {
		t.Fatal("ed25519 public key")
	}
	raw, err := base64.StdEncoding.DecodeString(s.Approver("a", "https://idp.example", "s", "low").Ed25519)
	if err != nil || !bytes.Equal(raw, ed) {
		t.Fatal("document ed25519 key is not the raw 32-byte public key")
	}

	mlPEM := mustRead(t, filepath.Join(dir, evidence.MLDSA65KeyFile))
	mlBlock, rest := pem.Decode(mlPEM)
	if mlBlock == nil || mlBlock.Type != "ML-DSA-65 PRIVATE KEY SEED" || len(mlBlock.Bytes) != 32 || len(rest) != 0 {
		t.Fatal("mldsa65 seed PEM")
	}
	mlPubPEM := mustRead(t, filepath.Join(dir, evidence.MLDSA65PubFile))
	mlPubBlock, rest := pem.Decode(mlPubPEM)
	if mlPubBlock == nil || mlPubBlock.Type != "ML-DSA-65 PUBLIC KEY" || len(mlPubBlock.Bytes) != 1952 || len(rest) != 0 {
		t.Fatal("mldsa65 public PEM")
	}
	mlRaw, err := base64.StdEncoding.DecodeString(s.Approver("a", "https://idp.example", "s", "low").MLDSA65)
	if err != nil || !bytes.Equal(mlRaw, mlPubBlock.Bytes) || !bytes.Equal(mlRaw, s.MLDSAPublic().Bytes()) {
		t.Fatal("document mldsa65 key is not PublicKey.Bytes()")
	}

	if err := os.Chmod(filepath.Join(dir, evidence.Ed25519KeyFile), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(dir); err != nil {
		t.Fatal(err)
	}
}

func TestPublicApproverDoesNotNeedPrivateKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := s.Approver("ada", "https://issuer.example/realms/pq", "ada", "critical")
	if err := os.Remove(filepath.Join(dir, evidence.Ed25519KeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, evidence.MLDSA65KeyFile)); err != nil {
		t.Fatal(err)
	}
	got, err := PublicApprover(dir, "ada", "https://issuer.example/realms/pq", "ada", "critical")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.OIDC != want.OIDC || got.MaxSeverity != want.MaxSeverity || got.Ed25519 != want.Ed25519 || got.MLDSA65 != want.MLDSA65 {
		t.Fatalf("public approver %+v, want %+v", got, want)
	}
}

func TestGenerateApproverKeysRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, filepath.Join(dir, evidence.Ed25519KeyFile))
	if err := GenerateApproverKeys(dir); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("second generate: %v", err)
	}
	if !bytes.Equal(before, mustRead(t, filepath.Join(dir, evidence.Ed25519KeyFile))) {
		t.Fatal("private key overwritten")
	}

	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, evidence.Ed25519PubFile), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := GenerateApproverKeys(dir2); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("existing pub: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, evidence.Ed25519KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial key set written")
	}

	dir3 := t.TempDir()
	if err := os.Symlink("elsewhere", filepath.Join(dir3, evidence.MLDSA65KeyFile)); err != nil {
		t.Fatal(err)
	}
	if err := GenerateApproverKeys(dir3); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("symlink: %v", err)
	}
}

func TestLoadSignerRejectsWidePermissions(t *testing.T) {
	for _, name := range []string{evidence.Ed25519KeyFile, evidence.MLDSA65KeyFile} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "keys")
			if err := GenerateApproverKeys(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, name), 0o640); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadSigner(dir); !errors.Is(err, ErrInsecureKeyPermissions) {
				t.Fatalf("LoadSigner: %v", err)
			}
		})
	}
}

func TestLoadSignerCorruptKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, evidence.MLDSA65KeyFile), []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(dir); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("LoadSigner: %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- test path under TempDir.
	if err != nil {
		t.Fatal(err)
	}
	return b
}
