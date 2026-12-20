//go:build modelmeasure

package migrate

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"pqtrail/internal/playbook"
)

func TestModelProposeMigrateAppNoFallback(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	src := filepath.Join(wd, "..", "..", "corpus", "migrate-app")
	if err := copyTreeForModel(src, root); err != nil {
		t.Fatal(err)
	}
	books, err := playbook.LoadDir(filepath.Join(wd, "..", "..", "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewOllama("http://127.0.0.1:11434", "qwen2.5-coder:7b")
	if err != nil {
		t.Fatal(err)
	}
	findings := []Finding{
		{RuleID: "TR02102-1-MD5", AssetName: "MD5", Primitive: "hash", Family: "MD5", Locations: []string{"hash.js"}},
		{RuleID: "TR02102-1-CLASSIC-SIG", AssetName: "RSA-SHA256", Primitive: "signature", Family: "RSASSA-PKCS1", Locations: []string{"sign.js"}},
		{RuleID: "TR02102-2-TLS12", AssetName: "TLS 1.2", Primitive: "protocol", Locations: []string{"tls-server.js"}},
	}
	res, err := ProposeNoFallback(context.Background(), Options{
		Repo:      root,
		Out:       t.TempDir(),
		Playbooks: books,
		Findings:  findings,
		Client:    client,
	})
	var report string
	if err != nil {
		report = "model-only propose failed: " + err.Error() + "\n"
	} else {
		report = "model-only propose client=" + res.Client + " patch_bytes=" + itoaLen(len(res.Patch)) + "\n" + string(res.Patch)
	}
	if err := os.WriteFile("/tmp/pqtrail-f6-model-app.txt", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Log(report)
}

func copyTreeForModel(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o644)
	})
}

func itoaLen(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
