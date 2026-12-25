package cbomkit

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"pqtrail/internal/policy"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestReadme(t *testing.T) {
	for _, ref := range policyRefs(t) {
		b, err := policy.Load(policyRoot, ref)
		if err != nil {
			t.Fatal(err)
		}
		for _, commit := range []string{"", testCommit} {
			files, err := Export(policyRoot, ref, Options{EvaluationDate: date, SourceCommit: commit})
			if err != nil {
				t.Fatal(err)
			}
			text := string(files[ReadmePath])
			// The export command as one line, without the shell continuations.
			flat := strings.Join(strings.Fields(strings.ReplaceAll(text, "\\\n", " ")), " ")
			command := "bin/pqtrail export cbomkit --policy " + ref.String() + " --date " + date + " --out "
			if commit != "" {
				command = "bin/pqtrail export cbomkit --policy " + ref.String() + " --date " + date + " --source-commit " + commit + " --out "
			}
			want := []string{
				"https://github.com/burakerdgn1/pqtrail", ref.String(), b.Digest, "Apache-2.0", "make build", command,
				"opa test opa/", "opa eval -d opa/ -i example/keycloak-cbom.json 'data.policies." + Name(ref.Name) + ".findings'",
				"Do not edit", "Load the whole directory", "sends CycloneDX 1.6", "has not reviewed it",
			}
			for _, w := range want {
				if !strings.Contains(flat, w) {
					t.Errorf("%s, commit %q: README lacks %q", ref, commit, w)
				}
			}
			if commit == "" && (strings.Contains(text, "--source-commit") || regexp.MustCompile(`(^|[^0-9a-f])[0-9a-f]{40}([^0-9a-f]|$)`).MatchString(text)) {
				t.Errorf("%s: README names a commit that was not given", ref)
			}
			if commit == "" && !strings.Contains(flat, "the policy digest is the pinned revision") {
				t.Errorf("%s: README names no pinned revision", ref)
			}
			if bsi := strings.HasPrefix(ref.Name, "tr-") || ref.Name == "bsi-ecc-hinweis"; bsi != strings.Contains(text, "(BSI)") {
				t.Errorf("%s: README names BSI: %v", ref, !bsi)
			}
			if strings.Contains(text, "@") && strings.Contains(strings.ReplaceAll(text, ref.String(), ""), "@") {
				t.Errorf("%s: placeholder left in the README", ref)
			}
			// The commit is in the README only: the policy OPA loads does not
			// depend on it.
			plain, err := Export(policyRoot, ref, Options{EvaluationDate: date})
			if err != nil {
				t.Fatal(err)
			}
			for p := range files {
				if p != ReadmePath && !bytes.Equal(files[p], plain[p]) {
					t.Errorf("%s: %s depends on the source commit", ref, p)
				}
			}
		}
	}
}

func TestSourceCommitRejects(t *testing.T) {
	for _, c := range []string{"HEAD", testCommit[:39], testCommit + "0", strings.ToUpper(testCommit), " " + testCommit[1:], testCommit + "\n", strings.Repeat("g", 40)} {
		if _, err := Export(policyRoot, currentTR, Options{EvaluationDate: date, SourceCommit: c}); err == nil || !strings.Contains(err.Error(), "source commit") {
			t.Errorf("source commit %q: err = %v", c, err)
		}
	}
}

// OPA loads, tests and builds the directory with the README in it, as a bundle
// and as plain files below another directory, the way CBOMkit keeps it.
func TestReadmeDoesNotDisturbOPA(t *testing.T) {
	opa := opaCLI(t)
	files, err := Export(policyRoot, currentTR, Options{EvaluationDate: date, SourceCommit: testCommit})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "opa", Name(currentTR.Name))
	if err := WriteDir(dir, files); err != nil {
		t.Fatal(err)
	}
	test := "package policies.p_test\n\nimport data.policies." + Name(currentTR.Name) + " as p\n\ntest_empty if count(p.findings) == 0 with input as {}\n"
	if err := os.WriteFile(filepath.Join(root, "opa", "p_test.rego"), []byte(test), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(opa, "test", filepath.Join(root, "opa")).CombinedOutput(); err != nil || !bytes.Contains(out, []byte("PASS: 1/1")) {
		t.Errorf("opa test: %v\n%s", err, out)
	}
	if out, err := exec.Command(opa, "build", "--bundle", dir, "--output", filepath.Join(root, "b.tar.gz")).CombinedOutput(); err != nil {
		t.Errorf("opa build: %v\n%s", err, out)
	}
	for _, args := range [][]string{{dir}, {"--bundle", dir}, {filepath.Join(root, "opa")}} {
		base := startOPA(t, args...)
		_, raw := send(t, "POST", base+"/v1/data/policies/"+Name(currentTR.Name), "application/json", wrapInput(edgeCBOM(t)))
		if fs, err := decodeResponse(raw); err != nil || len(fs) == 0 {
			t.Errorf("opa run %v: %d findings, %v", args, len(fs), err)
		}
	}
}
