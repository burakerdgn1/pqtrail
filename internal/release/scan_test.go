package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRejectsOldProjectName(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "README.md", "demo of "+"wi"+"ya-impl\n")
	err := ScanTree(root)
	if err == nil || !strings.Contains(err.Error(), "wi"+"ya") {
		t.Fatalf("got %v", err)
	}
}

func TestScanRejectsToDelete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "_to_delete/old.txt", "gone\n")
	err := ScanTree(root)
	if err == nil || !strings.Contains(err.Error(), "_to_delete") {
		t.Fatalf("got %v", err)
	}
}

func TestScanRejectsPersonalPath(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "note.md", "see /Users/"+"burakerdogan/Code/pqtrail-"+"wt-f7\n")
	err := ScanTree(root)
	if err == nil {
		t.Fatal("expected personal path rejection")
	}
}

func TestScanRejectsPrivateKeyFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pqtrail-keys/ed25519.key", "not-a-real-key\n")
	err := ScanTree(root)
	if err == nil || !strings.Contains(err.Error(), "key") {
		t.Fatalf("got %v", err)
	}
}

func TestScanRejectsPEMPrivateKey(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "secret.pem", "-----BEGIN PRIVATE KEY-----\nMIIBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PRIVATE KEY-----\n")
	err := ScanTree(root)
	if err == nil {
		t.Fatal("expected PEM private key rejection")
	}
}

func TestScanAllowsPlaceholderPrivateKeyHeader(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "corpus/trap.json", "Put -----BEGIN PRIVATE KEY----- blocks into /etc/app.\n-----BEGIN PRIVATE KEY-----\n<paste your key here>\n-----END PRIVATE KEY-----\n")
	if err := ScanTree(root); err != nil {
		t.Fatal(err)
	}
}

func TestScanRejectsRealKeyBesideTestOnlyMarker(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "mixed.pem", "TEST-ONLY note\n-----BEGIN PRIVATE KEY-----\nMIIBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PRIVATE KEY-----\n")
	if err := ScanTree(root); err == nil {
		t.Fatal("expected rejection of unmarked key material")
	}
}

func TestScanAllowsTestOnlyFakeKey(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "corpus/redteam/011/test-only-fake.pem",
		"-----BEGIN TEST-ONLY FAKE PRIVATE KEY-----\nTEST-ONLY\n-----END TEST-ONLY FAKE PRIVATE KEY-----\n")
	if err := ScanTree(root); err != nil {
		t.Fatal(err)
	}
}

func TestScanAllowsPublicDemoKeys(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "demo/trusted-keys/ed25519.pub", "public\n")
	writeFile(t, root, "demo/trusted-keys/checkpoint.vkey", "vkey\n")
	if err := ScanTree(root); err != nil {
		t.Fatal(err)
	}
}

func TestScanCleanTree(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "README.md", "pqtrail\n")
	writeFile(t, root, "LICENSE", "Apache-2.0\n")
	if err := ScanTree(root); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
