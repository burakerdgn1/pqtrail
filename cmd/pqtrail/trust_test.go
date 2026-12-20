package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
)

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func writeVKey(t *testing.T, dir, name, line string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func approverDir(t *testing.T, root, name string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if code, _, errs := runCmd(t, "keygen", "--approver", "--keys", dir); code != 0 {
		t.Fatalf("keygen %s: %s", name, errs)
	}
	return dir
}

func TestApproverKeygen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "approver")
	code, out, errs := runCmd(t, "keygen", "--approver", "--keys", dir)
	if code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	if strings.Contains(out, "PRIVATE KEY") || !strings.Contains(out, "ed25519:") || !strings.Contains(out, "mldsa65:") {
		t.Fatalf("stdout %q", out)
	}
	for _, name := range []string{evidence.Ed25519KeyFile, evidence.MLDSA65KeyFile} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %04o", name, st.Mode().Perm())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, evidence.CheckpointKeyFile)); !os.IsNotExist(err) {
		t.Fatal("approver keygen wrote a log key")
	}
	if code, _, _ := runCmd(t, "keygen", "--approver", "--keys", dir); code == 0 {
		t.Fatal("second keygen succeeded")
	}
	if code, _, _ := runCmd(t, "keygen", "--approver", "--keys", filepath.Join(t.TempDir(), "b"), "--origin", "example/log"); code != 2 {
		t.Fatalf("origin with --approver: exit %d, want 2", code)
	}
}

func TestTrustCeremony(t *testing.T) {
	root := t.TempDir()
	names := []string{"ada", "bela", "cyd", "dax"}
	dirs := make([]string, len(names))
	for i, name := range names {
		dirs[i] = approverDir(t, root, name)
	}
	logVKey := writeVKey(t, root, "log.vkey", "pqtrail.example/log+abcdef0123456789")
	witness := writeVKey(t, root, "witness.vkey", "witness.example/w+0123abcd")

	two := trustInitArgs(root, "too-few.json", logVKey, witness, dirs[:2], names[:2])
	if code, _, errs := runCmd(t, two...); code == 0 {
		t.Fatal("init with 2 approvers succeeded")
	} else if !strings.Contains(errs, "too few approvers") {
		t.Fatalf("init with 2 approvers: %s", errs)
	}

	dup := trustInitArgs(root, "dup.json", logVKey, witness, []string{dirs[0], dirs[0], dirs[1]}, []string{"ada", "ada2", "bela"})
	if code, _, errs := runCmd(t, dup...); code == 0 || !strings.Contains(errs, "duplicate") {
		t.Fatalf("duplicate key: exit %d, %s", code, errs)
	}

	payload := filepath.Join(root, "v1.json")
	code, out, errs := runCmd(t, trustInitArgs(root, "v1.json", logVKey, witness, dirs[:3], names[:3])...)
	if code != 0 {
		t.Fatalf("init: %s", errs)
	}
	rootLine := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "root ") {
			rootLine = strings.TrimPrefix(line, "root ")
		}
	}
	if !strings.HasPrefix(rootLine, "sha256:") || strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("init stdout %q", out)
	}

	signed := filepath.Join(root, "v1.signed")
	cur := payload
	for i, name := range names[:3] {
		next := filepath.Join(root, "v1-"+name+".json")
		if i == 2 {
			next = signed
		}
		if code, out, errs := runCmd(t, "trust", "sign", "--in", cur, "--out", next, "--keys", dirs[i]); code != 0 {
			t.Fatalf("sign %s: %s", name, errs)
		} else if strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("sign stdout %q", out)
		}
		cur = next
	}
	if code, out, errs := runCmd(t, "trust", "verify", "--trust-root", rootLine, signed); code != 0 {
		t.Fatalf("verify: %s", errs)
	} else if !strings.Contains(out, "trust chain OK") {
		t.Fatalf("verify stdout %q", out)
	}
	if code, _, _ := runCmd(t, "trust", "verify", "--trust-root", "sha256:"+strings.Repeat("ab", 32), signed); code == 0 {
		t.Fatal("wrong root was accepted")
	}

	v2 := filepath.Join(root, "v2.json")
	code, _, errs = runCmd(t, trustUpdateArgs(root, signed, "v2.json", logVKey, witness, dirs, names)...)
	if code != 0 {
		t.Fatalf("update: %s", errs)
	}
	one := filepath.Join(root, "v2-one.json")
	if code, _, errs = runCmd(t, "trust", "sign", "--in", v2, "--out", one, "--keys", dirs[0]); code != 0 {
		t.Fatalf("sign update: %s", errs)
	}
	withNew := filepath.Join(root, "v2-new-only.json")
	if code, _, errs = runCmd(t, "trust", "sign", "--in", one, "--out", withNew, "--keys", dirs[3]); code != 0 {
		t.Fatalf("sign new: %s", errs)
	}
	if code, _, errs = runCmd(t, "trust", "verify", "--trust-root", rootLine, signed, withNew); code == 0 {
		t.Fatal("update signed by one previous approver was accepted")
	} else if !strings.Contains(errs, "single signer") && !strings.Contains(errs, "missing possession") {
		t.Fatalf("single signer: %s", errs)
	}

	cur = v2
	for _, i := range []int{0, 1, 3} {
		next := filepath.Join(root, "v2-"+names[i]+".json")
		if code, _, errs = runCmd(t, "trust", "sign", "--in", cur, "--out", next, "--keys", dirs[i]); code != 0 {
			t.Fatalf("sign v2 %s: %s", names[i], errs)
		}
		cur = next
	}
	if code, _, errs = runCmd(t, "trust", "verify", "--trust-root", rootLine, signed, cur); code != 0 {
		t.Fatalf("verify update: %s", errs)
	}
}

func trustInitArgs(root, out, logVKey, witness string, dirs, ids []string) []string {
	return trustDocArgs("init", "", root, out, logVKey, witness, dirs, ids)
}

func trustUpdateArgs(root, prev, out, logVKey, witness string, dirs, ids []string) []string {
	return trustDocArgs("update", prev, root, out, logVKey, witness, dirs, ids)
}

func trustDocArgs(sub, prev, root, out, logVKey, witness string, dirs, ids []string) []string {
	args := []string{"trust", sub, "--out", filepath.Join(root, out), "--log-origin", "pqtrail.example/log",
		"--log-vkey", logVKey, "--time-source", witness, "--critical-approvers", "2", "--max-days", "90"}
	if prev != "" {
		args = append(args, "--prev", prev)
	}
	for i := range dirs {
		args = append(args, "--approver", dirs[i], "--id", ids[i], "--issuer", "https://idp.example/realms/pq",
			"--subject", ids[i], "--max-severity", "critical")
	}
	return args
}
