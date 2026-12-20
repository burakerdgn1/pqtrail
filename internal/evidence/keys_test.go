package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestGenerateKeysPermissionsAndIDs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateKeysWithOrigin(dir, "example.test/log"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("key dir mode %04o, want 0700", st.Mode().Perm())
	}
	want := map[string]os.FileMode{
		Ed25519KeyFile: 0o600, MLDSA65KeyFile: 0o600, CheckpointKeyFile: 0o600,
		Ed25519PubFile: 0o644, MLDSA65PubFile: 0o644, CheckpointVKey: 0o644,
	}
	for name, mode := range want {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s mode %04o, want %04o", name, st.Mode().Perm(), mode)
		}
	}
	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v.Ed25519KeyID() != s.Verifier().Ed25519KeyID() || v.MLDSA65KeyID() != s.Verifier().MLDSA65KeyID() {
		t.Error("signer and verifier key IDs differ")
	}
	if v.CheckpointVerifierKey() != s.Verifier().CheckpointVerifierKey() {
		t.Error("derived checkpoint vkey differs from checkpoint.vkey")
	}
	if v.Origin() != "example.test/log" || s.NoteSigner().Name() != "example.test/log" {
		t.Errorf("origin %q", v.Origin())
	}
	if !regexp.MustCompile(`^ed25519:[0-9a-f]{32}$`).MatchString(v.Ed25519KeyID()) {
		t.Errorf("bad ed25519 key id %q", v.Ed25519KeyID())
	}
	if !regexp.MustCompile(`^mldsa65:[0-9a-f]{32}$`).MatchString(v.MLDSA65KeyID()) {
		t.Errorf("bad mldsa65 key id %q", v.MLDSA65KeyID())
	}
}

func TestGenerateKeysRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, Ed25519KeyFile))
	if err := GenerateKeys(dir); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("second GenerateKeys: %v, want ErrKeysExist", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, Ed25519KeyFile))
	if string(before) != string(after) {
		t.Fatal("key overwritten")
	}

	// A single pre-existing file also blocks generation.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, CheckpointVKey), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKeys(dir2); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("GenerateKeys with existing vkey: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, Ed25519KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial key set written")
	}
}

func TestLoadSignerRejectsWidePermissions(t *testing.T) {
	for _, name := range []string{Ed25519KeyFile, MLDSA65KeyFile, CheckpointKeyFile} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := GenerateKeys(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, name), 0o640); err != nil {
				t.Fatal(err)
			}
			_, err := LoadSigner(dir)
			if !errors.Is(err, ErrInsecureKeyPermissions) {
				t.Fatalf("LoadSigner: %v, want ErrInsecureKeyPermissions", err)
			}
			// The verifier only needs public files.
			if _, err := LoadVerifier(dir); err != nil {
				t.Fatalf("LoadVerifier: %v", err)
			}
		})
	}
}

func TestLoadVerifierReadsOnlyPublicFiles(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Ed25519KeyFile, MLDSA65KeyFile, CheckpointKeyFile} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, name+".moved")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadVerifier(dir); err != nil {
		t.Fatalf("LoadVerifier without private keys: %v", err)
	}
}

func TestGenerateKeysInvalidOrigin(t *testing.T) {
	for _, o := range []string{"", "has space", "a+b"} {
		if err := GenerateKeysWithOrigin(t.TempDir(), o); !errors.Is(err, ErrInvalidOrigin) {
			t.Errorf("origin %q: %v", o, err)
		}
	}
}

func TestLoadSignerCorruptKey(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, MLDSA65KeyFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(dir); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("LoadSigner: %v, want ErrInvalidKey", err)
	}
}
