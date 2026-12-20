package release

import (
	"os"
	"path/filepath"
	"testing"
)

func TestChecksumsMatchAndRejectByteChange(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "pqtrail_linux_amd64.tar.gz")
	if err := os.WriteFile(archive, []byte("archive-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	sumFile := filepath.Join(dir, "checksums.txt")
	if err := WriteChecksums(dir, sumFile, []string{"pqtrail_linux_amd64.tar.gz"}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir, sumFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("archive-byteS"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir, sumFile); err == nil {
		t.Fatal("expected checksum mismatch")
	}
}

func TestChecksumsRejectMissingFile(t *testing.T) {
	dir := t.TempDir()
	sumFile := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumFile, []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  missing.tar.gz\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksums(dir, sumFile); err == nil {
		t.Fatal("expected missing file")
	}
}
