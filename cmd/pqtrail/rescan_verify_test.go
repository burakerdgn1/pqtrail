package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyDiffRejectsUnsignedStatement(t *testing.T) {
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	logDir := filepath.Join(root, "log")
	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	stmt := filepath.Join(root, "statement.json")
	if err := os.WriteFile(stmt, []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := filepath.Join(root, "prev.json")
	next := filepath.Join(root, "next.json")
	if err := os.WriteFile(prev, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, []byte(`{"x":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCLI(t, "verify", "--diff-statement", stmt,
		"--prev-bundle", prev, "--new-bundle", next, "--log", logDir, "--keys", keys)
	if code == 0 {
		t.Fatal("unsigned diff statement verified")
	}
	if !containsAny(errs, "envelope", "signature", "DSSE", "dsse") {
		t.Fatalf("unsigned statement failed for the wrong reason: %s", errs)
	}
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if len(p) > 0 && (len(s) >= len(p)) {
			for i := 0; i+len(p) <= len(s); i++ {
				if s[i:i+len(p)] == p {
					return true
				}
			}
		}
	}
	return false
}
