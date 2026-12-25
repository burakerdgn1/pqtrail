package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignLocalRejectsKeyInsideRepo(t *testing.T) {
	root := repoRoot(t)
	key := filepath.Join(root, "cosign.key")
	if err := os.WriteFile(key, []byte("not-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// As in TestSignLocalRejectsDotDotKey: out of the tree afterwards.
	moved := t.TempDir()
	t.Cleanup(func() {
		if err := os.Rename(key, filepath.Join(moved, "cosign.key")); err != nil {
			t.Errorf("move the test key out of the tree: %v", err)
		}
	})
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), t.TempDir(), key)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected rejection, got %s", out)
	}
	if !strings.Contains(string(out), "inside the repository") {
		t.Fatalf("got %s", out)
	}
}

func TestSignLocalRejectsDotDotKey(t *testing.T) {
	root := repoRoot(t)
	key := filepath.Join(root, "cosign-dotdot.key")
	if err := os.WriteFile(key, []byte("not-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Moved out of the tree afterwards, also where there is no _to_delete
	// (the public copy); a fake key left in the root fails check-public.
	moved := t.TempDir()
	t.Cleanup(func() {
		if err := os.Rename(key, filepath.Join(moved, "cosign-dotdot.key")); err != nil {
			t.Errorf("move the test key out of the tree: %v", err)
		}
	})
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), t.TempDir(), filepath.Join(root, "docs", "..", "cosign-dotdot.key"))
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected rejection, got %s", out)
	}
	if !strings.Contains(string(out), "inside the repository") {
		t.Fatalf("got %s", out)
	}
}

func TestReleaseScriptsKeepLocalCosignOffline(t *testing.T) {
	root := repoRoot(t)
	sign, err := os.ReadFile(filepath.Join(root, "scripts", "sign-local.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sign), "--tlog-upload=false") {
		t.Fatal("sign-local.sh must disable Rekor upload for a local key")
	}
	verify, err := os.ReadFile(filepath.Join(root, "scripts", "verify-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(verify), "--insecure-ignore-tlog") {
		t.Fatal("verify-release.sh must verify a local-key signature without a Rekor entry")
	}
}

func TestSignLocalOfflineRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("cosign"); err != nil {
		t.Fatal("cosign is required for the local signing round trip")
	}
	root := repoRoot(t)
	dist := t.TempDir()
	writeOfflineDist(t, root, dist)

	keyDir := t.TempDir()
	prefix := filepath.Join(keyDir, "offline")
	gen := exec.Command("cosign", "generate-key-pair", "--output-key-prefix", prefix)
	gen.Env = append(os.Environ(), "COSIGN_PASSWORD=test-only-offline-sign")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("generate-key-pair: %v\n%s", err, out)
	}

	sign := exec.Command("bash", filepath.Join(root, "scripts", "sign-local.sh"), dist, prefix+".key")
	sign.Dir = root
	sign.Env = append(os.Environ(), "COSIGN_PASSWORD=test-only-offline-sign")
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("sign-local: %v\n%s", err, out)
	}

	archive := filepath.Join(dist, "pqtrail_linux_amd64.tar.gz")
	offline := exec.Command("cosign", "verify-blob", "--key", prefix+".pub", "--signature", archive+".sig", archive)
	if err := offline.Run(); err == nil {
		t.Fatal("signature was accepted without --insecure-ignore-tlog; it was uploaded to Rekor")
	}

	commit := "offlinecommit"
	verify := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), dist, commit, prefix+".pub")
	verify.Dir = root
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("verify-release: %v\n%s", err, out)
	}

	// A digest from outside the download pins the key inside it.
	pub, err := os.ReadFile(prefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(pub))
	for _, tc := range []struct {
		name, pub, digest, want string
		ok                      bool
	}{
		{name: "matching digest", pub: prefix + ".pub", digest: digest, ok: true},
		{name: "matching digest in upper case", pub: prefix + ".pub", digest: strings.ToUpper(digest), ok: true},
		{name: "wrong digest", pub: prefix + ".pub", digest: strings.Repeat("0", 64), want: "does not match"},
		{name: "not a digest", pub: prefix + ".pub", digest: digest[:63], want: "64 hex digits"},
		{name: "empty digest", pub: prefix + ".pub", want: "64 hex digits"},
		{name: "digest without a key", digest: digest, want: "needs COSIGN_PUB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), dist, commit, tc.pub, tc.digest)
			pinned.Dir = root
			out, err := pinned.CombinedOutput()
			if (err == nil) != tc.ok || !strings.Contains(string(out), tc.want) {
				t.Fatalf("err %v, want ok=%v and %q\n%s", err, tc.ok, tc.want, out)
			}
			if !tc.ok && strings.Contains(string(out), "Verified OK") {
				t.Fatalf("signatures were checked before the key was pinned:\n%s", out)
			}
		})
	}

	extra := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), dist, commit, prefix+".pub", digest, "extra")
	extra.Dir = root
	if out, err := extra.CombinedOutput(); err == nil || !strings.Contains(string(out), "usage:") {
		t.Fatalf("a fifth argument was ignored: %v\n%s", err, out)
	}
	// Every step must read the directory the caller named, from any cwd.
	relative := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), filepath.Base(dist), commit, prefix+".pub", digest)
	relative.Dir = filepath.Dir(dist)
	if out, err := relative.CombinedOutput(); err != nil {
		t.Fatalf("relative DIST_DIR outside the repository: %v\n%s", err, out)
	}

	otherDir := t.TempDir()
	other := filepath.Join(otherDir, "other")
	genOther := exec.Command("cosign", "generate-key-pair", "--output-key-prefix", other)
	genOther.Env = append(os.Environ(), "COSIGN_PASSWORD=test-only-offline-sign")
	if out, err := genOther.CombinedOutput(); err != nil {
		t.Fatalf("generate other key: %v\n%s", err, out)
	}
	wrong := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), dist, commit, other+".pub")
	wrong.Dir = root
	if err := wrong.Run(); err == nil {
		t.Fatal("expected verify-release to reject a different public key")
	}

	if err := os.Remove(archive + ".sig"); err != nil {
		t.Fatal(err)
	}
	missing := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), dist, commit, prefix+".pub")
	missing.Dir = root
	out, err := missing.CombinedOutput()
	if err == nil {
		t.Fatal("expected verify-release to reject a missing signature")
	}
	if !strings.Contains(string(out), "missing signature") {
		t.Fatalf("got %s", out)
	}
}

func writeOfflineDist(t *testing.T, root, dist string) {
	t.Helper()
	archive := filepath.Join(dist, "pqtrail_linux_amd64.tar.gz")
	if err := os.WriteFile(archive, []byte("offline-archive\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := exec.Command("go", "run", "./cmd/releaseartifact", "checksums", dist, "pqtrail_linux_amd64.tar.gz")
	sum.Dir = root
	sum.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
	if out, err := sum.CombinedOutput(); err != nil {
		t.Fatalf("checksums: %v\n%s", err, out)
	}
	prov := exec.Command("go", "run", "./cmd/releaseartifact", "provenance",
		filepath.Join(dist, "provenance.json"), "offlinecommit", "local-snapshot", archive)
	prov.Dir = root
	prov.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
	if out, err := prov.CombinedOutput(); err != nil {
		t.Fatalf("provenance: %v\n%s", err, out)
	}
}
