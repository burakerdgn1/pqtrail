package migrate

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyOpenSSLRejectsGroupOrWorldWritable(t *testing.T) {
	bin, err := ResolveOpenSSL()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copied := filepath.Join(dir, "openssl")
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(copied, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOpenSSL(copied); err == nil {
		t.Fatal("group-writable OpenSSL was accepted")
	}
	if err := os.Chmod(copied, 0o757); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOpenSSL(copied); err == nil {
		t.Fatal("world-writable OpenSSL was accepted")
	}
	if err := os.Chmod(copied, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOpenSSL(copied); err != nil {
		t.Fatalf("owner-only writable OpenSSL was rejected: %v", err)
	}
}

func TestRSAPatchRechecksOpenSSLModeBeforeExec(t *testing.T) {
	root := copyTree(t, filepath.Join(repoRoot(t), "corpus", "migrate-app"))
	res, err := Propose(context.Background(), Options{
		Repo:      root,
		Out:       t.TempDir(),
		Playbooks: loadBooks(t),
		Findings: []Finding{{
			RuleID: "TR02102-1-CLASSIC-SIG", AssetName: "RSA-SHA256", Primitive: "signature", Family: "RSASSA-PKCS1", Locations: []string{"sign.js"},
		}},
		Client: NewRules(),
	})
	if err != nil {
		t.Fatal(err)
	}
	patch := string(res.Patch)
	if !strings.Contains(patch, "0o022") && !strings.Contains(patch, "group") && !strings.Contains(patch, "writable") {
		t.Fatal("RSA patch does not re-check that OpenSSL is not group- or world-writable before exec")
	}
	if strings.Count(patch, "pqtrailCheckOpenSSL()") < strings.Count(patch, "execFileSync(PQTRAIL_OPENSSL") {
		t.Fatal("RSA patch does not re-check OpenSSL before every execFileSync")
	}
	rest := patch
	for {
		execAt := strings.Index(rest, "execFileSync(PQTRAIL_OPENSSL")
		if execAt < 0 {
			break
		}
		before := rest[:execAt]
		checkAt := strings.LastIndex(before, "pqtrailCheckOpenSSL()")
		if checkAt < 0 {
			t.Fatal("RSA patch calls execFileSync without a preceding OpenSSL mode check")
		}
		rest = rest[execAt+1:]
	}
}

func TestRSAPatchRejectsOpenSSLMadeWritableAfterParse(t *testing.T) {
	bin, err := ResolveOpenSSL()
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "openssl")
	rawBin, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copied, rawBin, 0o755); err != nil {
		t.Fatal(err)
	}

	root := copyTree(t, filepath.Join(repoRoot(t), "corpus", "migrate-app"))
	res, err := Propose(context.Background(), Options{
		Repo:      root,
		Out:       t.TempDir(),
		Playbooks: loadBooks(t),
		Findings: []Finding{{
			RuleID: "TR02102-1-CLASSIC-SIG", AssetName: "RSA-SHA256", Primitive: "signature", Family: "RSASSA-PKCS1", Locations: []string{"sign.js"},
		}},
		Client: NewRules(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(root, res.Patch, allowGate{}); err != nil {
		t.Fatal(err)
	}
	signPath := filepath.Join(root, "sign.js")
	src, err := os.ReadFile(signPath)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := strings.ReplaceAll(string(src), bin, copied)
	if rewritten == string(src) {
		t.Fatal("patched sign.js does not embed the resolved OpenSSL path")
	}
	if err := os.WriteFile(signPath, []byte(rewritten), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := filepath.Join(root, "recheck-openssl.js")
	script := `'use strict';
const sign = require('./sign.js');
process.stdout.write('parsed\n');
process.stdin.once('data', () => {
  try {
    const kp = sign.generateTestKeyPair();
    sign.signPayload(kp.privateKey, Buffer.from('pqtrail'));
    process.stderr.write('signed after openssl became writable\n');
    process.exit(2);
  } catch (err) {
    process.stderr.write(String(err && err.message ? err.message : err) + '\n');
    process.exit(1);
  }
});
`
	if err := os.WriteFile(runner, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", runner)
	cmd.Dir = root
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = cmd.Wait()
		t.Fatalf("patched module did not parse: %v\n%s", err, stderr.String())
	}
	if strings.TrimSpace(line) != "parsed" {
		_ = cmd.Process.Kill()
		t.Fatalf("unexpected parse marker %q", line)
	}
	if err := os.Chmod(copied, 0o775); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal(err)
	}
	if _, err := stdin.Write([]byte("go\n")); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal(err)
	}
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if waitErr == nil {
		t.Fatal("sign succeeded after OpenSSL became group-writable")
	}
	if !strings.Contains(stderr.String(), "group- or world-writable") {
		t.Fatalf("runtime recheck did not reject writable OpenSSL: %v\n%s", waitErr, stderr.String())
	}
}
