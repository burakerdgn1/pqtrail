package cbomkit

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

const upstreamBundle = "../../../docs/upstream/cbomkit/opa/tr_02102_1"
const upstreamPatch = "../../../docs/upstream/cbomkit-tr-02102-1.patch"

var readmeCommitRe = regexp.MustCompile(`--source-commit ([0-9a-f]{40})`)

// The committed bundle is what the exporter writes today, file for file. The
// source commit is read from its README, so that an export from another commit
// needs no change here.
func TestUpstreamTR021021BundleMatchesExport(t *testing.T) {
	opts := Options{EvaluationDate: "2026-12-25"}
	if raw, err := os.ReadFile(filepath.Join(upstreamBundle, ReadmePath)); err == nil {
		if m := readmeCommitRe.FindSubmatch(raw); m != nil {
			opts.SourceCommit = string(m[1])
		}
	}
	files, err := Export(policyRoot, currentTR, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("export produced no files")
	}
	committed, err := readBundle(upstreamBundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range sortedKeys(files) {
		got, ok := committed[path]
		if !ok {
			t.Errorf("upstream bundle: missing %s", path)
		} else if !bytes.Equal(got, files[path]) {
			t.Errorf("upstream bundle: %s differs from export", path)
		}
	}
	for _, path := range sortedKeys(committed) {
		if _, ok := files[path]; !ok {
			t.Errorf("upstream bundle: %s is not part of the export", path)
		}
	}
}

func TestUpstreamTR021021PatchAddsBundle(t *testing.T) {
	raw, err := os.ReadFile(upstreamPatch)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, path := range []string{
		"opa/tr_02102_1/.manifest",
		"opa/tr_02102_1/policies/tr_02102_1.rego",
		"opa/tr_02102_1/pqtrail_cbomkit/tr_02102_1.rego",
		"opa/tr_02102_1/pqtrail/tr-02102-1/classify.rego",
		"opa/tr_02102_1/pqtrail/tr-02102-1/rules.rego",
	} {
		if !bytes.Contains(raw, []byte("+++ b/"+path)) {
			t.Fatalf("patch does not add %s", path)
		}
	}
	if !bytes.Contains(raw, []byte("package policies.tr_02102_1")) {
		t.Fatal("patch does not contain the CBOMkit findings package")
	}
	_ = text

	dir := t.TempDir()
	patchPath, err := filepath.Abs(upstreamPatch)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "apply", "--whitespace=nowarn", patchPath)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply: %v\n%s", err, out)
	}
	wantRoot := upstreamBundle
	err = filepath.Walk(wantRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(wantRoot, path)
		if err != nil {
			return err
		}
		gotPath := filepath.Join(dir, "opa", "tr_02102_1", rel)
		got, err := os.ReadFile(gotPath)
		if err != nil {
			t.Fatalf("applied patch missing %s: %v", rel, err)
		}
		want, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("applied patch %s differs from the upstream bundle", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUpstreamTR021021BundleEvaluates(t *testing.T) {
	query := cbomkitQuery(t, "tr_02102_1", upstreamBundle)
	findings, err := decodeResponse(query(wrapInput(readFile(t, smallCBOM))))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("upstream TR-02102-1 bundle returned no findings")
	}
	got := map[string]string{}
	for _, f := range findings {
		if f.Value == nil || !bytes.Contains([]byte(*f.Value), []byte(" section ")) {
			ref, rule := "", ""
			if f.BomRef != nil {
				ref = *f.BomRef
			}
			if f.Rule != nil {
				rule = *f.Rule
			}
			t.Errorf("%s %s: value lacks section citation", ref, rule)
		}
		if f.Rule != nil && *f.Rule != "TR02102-1-UNRESOLVED" && *f.Rule != "TR02102-1-CONFLICT" && (f.Value == nil || !bytes.Contains([]byte(*f.Value), []byte("BSI TR-02102-1"))) {
			t.Errorf("%s: BSI finding lacks TR-02102-1 document citation", *f.Rule)
		}
		if f.BomRef != nil && f.Result != nil {
			got[*f.BomRef] = *f.Result
		}
	}
	for _, ref := range []string{"crypto:md5", "crypto:aes128ecb", "crypto:rsa2048"} {
		if got[ref] != QuantumVulnerable {
			t.Errorf("%s: result %q, want quantum-vulnerable", ref, got[ref])
		}
	}
	if got["crypto:sha256"] != NotApplicable {
		t.Errorf("crypto:sha256: result %q, want na", got["crypto:sha256"])
	}
}
