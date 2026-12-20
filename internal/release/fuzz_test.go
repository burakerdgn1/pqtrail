package release

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzVerifyChecksums(f *testing.F) {
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  a.tar.gz\n"))
	f.Add([]byte("not-a-checksum\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		dir := t.TempDir()
		sum := filepath.Join(dir, "checksums.txt")
		if err := os.WriteFile(sum, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = VerifyChecksums(dir, sum)
	})
}

func FuzzVerifyProvenance(f *testing.F) {
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1"}`))
	f.Add([]byte("not-json"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		dir := t.TempDir()
		prov := filepath.Join(dir, "provenance.json")
		if err := os.WriteFile(prov, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = VerifyProvenance(prov, "abc1234", dir)
	})
}
