package trust

import (
	"path/filepath"
	"testing"
)

func newSigner(t testing.TB) *Signer {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
