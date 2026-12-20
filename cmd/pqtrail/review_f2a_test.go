package main

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"pqtrail/internal/evidence"
)

// Regression tests for docs/notes/review-F2-A.md (A1, A2, A3, A7-A10, A15).

// forge signs and logs a new bundle with the operator's own keys, after edit
// changed what it says: a producer who lies, not an outsider who tampers.
func (e *env) forge(name string, edit func(art map[string][]byte, cb *evidence.CBOMPredicate, ev *evidence.EvaluationPredicate)) string {
	t := e.t
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := evidence.LoadVerifier(e.keys)
	must(err)
	raw, err := os.ReadFile(e.bundlePath())
	must(err)
	ver, err := evidence.VerifyBundle(t.Context(), raw, e.log, v)
	must(err)
	var cb evidence.CBOMPredicate
	var ev evidence.EvaluationPredicate
	var rp evidence.ReportPredicate
	must(ver.Statements["cbom"].DecodePredicate(&cb))
	must(ver.Statements["evaluation"].DecodePredicate(&ev))
	must(ver.Statements["report"].DecodePredicate(&rp))
	art := maps.Clone(ver.Artifacts)
	evalD, repD := ver.ResultDigest, ver.ReportDigest
	edit(art, &cb, &ev)
	if d, ok := art["evaluation"]; ok {
		evalD = evidence.DigestOf(d)
	}
	if d, ok := art["report"]; ok {
		repD = evidence.DigestOf(d)
	}
	cs, err := evidence.NewCBOMStatement(ver.CBOMDigest, cb)
	must(err)
	es, err := evidence.NewEvaluationStatement(evalD, ver.CBOMDigest, ev)
	must(err)
	rs, err := evidence.NewReportStatement(repD, evalD, rp)
	must(err)
	signer, err := evidence.LoadSigner(e.keys)
	must(err)
	lg, err := evidence.OpenLog(t.Context(), e.log, signer)
	must(err)
	var in []evidence.BundleInput
	for i, st := range []*evidence.Statement{cs, es, rs} {
		envl, err := evidence.Sign(signer, st)
		must(err)
		idx, err := lg.AppendEnvelope(t.Context(), envl)
		must(err)
		in = append(in, evidence.BundleInput{Name: []string{"cbom", "evaluation", "report"}[i], Envelope: envl, LogIndex: idx})
	}
	b, err := evidence.BuildBundle(t.Context(), lg, in, art)
	must(err)
	must(lg.Close(t.Context()))
	p := filepath.Join(e.root, name)
	must(os.WriteFile(p, b, 0o600))
	return p
}

type (
	arts = map[string][]byte
	cbp  = evidence.CBOMPredicate
	evp  = evidence.EvaluationPredicate
)

func TestVerifyChecksEvaluationWithoutReevaluate(t *testing.T) {
	e := newEnv(t)
	e.scan()
	if code, _, errs := e.verify(e.forge("same.json", func(arts, *cbp, *evp) {}), "--reevaluate"); code != 0 {
		t.Fatalf("unchanged re-signed bundle: %s", errs)
	}
	for name, c := range map[string]struct {
		edit func(arts, *cbp, *evp)
		want string
	}{
		"counts":      {func(_ arts, _ *cbp, p *evp) { p.Evaluations[0].FindingCounts = map[string]int{"info": 1} }, "disagrees"},
		"no policies": {func(_ arts, _ *cbp, p *evp) { p.Evaluations = nil }, "no policy evaluation"},
		"no policies, no artifact": {func(a arts, _ *cbp, p *evp) {
			p.Evaluations = nil
			delete(a, "evaluation")
		}, "no policy evaluation"},
		"garbage artifact": {func(a arts, _ *cbp, _ *evp) { a["evaluation"] = []byte("garbage") }, "evaluation artifact"},
	} {
		code, out, errs := e.verify(e.forge("forged.json", c.edit))
		mustFail(t, name, code, errs, c.want)
		if strings.Contains(out, "critical=") {
			t.Errorf("%s: unchecked counts printed:\n%s", name, out)
		}
	}
	code, out, errs := e.verify(e.forge("noart.json", func(a arts, _ *cbp, _ *evp) { delete(a, "evaluation") }))
	if code != 0 || !strings.Contains(out, "not checked") {
		t.Errorf("bundle without evaluation artifact: exit %d, no warning: %s%s", code, out, errs)
	}
}

func TestReevaluateReproducesReport(t *testing.T) {
	e := newEnv(t)
	for _, ctxArgs := range [][]string{nil, {"--context", e.writeFile(e.root, "c.json", testContext)},
		{"--context", e.writeFile(e.root, "d.json", `{"version":"pqtrail-context/v0.1"}`)}} {
		e.scan(ctxArgs...)
		code, out, errs := e.verify(e.bundlePath(), "--reevaluate")
		if code != 0 || !strings.Contains(out, "OK report") {
			t.Fatalf("%v: exit %d\n%s%s", ctxArgs, code, out, errs)
		}
	}
	p := e.forge("lie.json", func(a arts, _ *cbp, _ *evp) { a["report"] = []byte("# Report\n\nNo findings.\n") })
	code, _, errs := e.verify(p, "--reevaluate")
	mustFail(t, "forged report", code, errs, "report")
	// Plain verify cannot know; it has to say so.
	if code, out, _ := e.verify(p); code != 0 || !strings.Contains(out, "report text was not reproduced") {
		t.Errorf("plain verify does not say that the report was not reproduced (exit %d):\n%s", code, out)
	}
}

func TestEmptyFlagValuesRefused(t *testing.T) {
	e := newEnv(t)
	e.scan()
	for _, f := range []string{"--expect-commit", "--expect-target", "--extract"} {
		if code, _, errs := e.verify(e.bundlePath(), f, ""); code != 2 || !strings.Contains(errs, f[1:]) {
			t.Errorf("verify %s \"\": exit %d, want 2: %s", f, code, errs)
		}
	}
	if code, _, _ := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--keys", e.keys,
		"--policy-root", e.policyRoot, "--context", ""); code != 2 {
		t.Errorf("scan --context \"\": exit %d, want 2", code)
	}
	if code, _, errs := e.verify(e.bundlePath(), "--policy", "tr-02102-1@2099-01"); code != 2 || !strings.Contains(errs, "--reevaluate") {
		t.Errorf("--policy without --reevaluate: exit %d, want 2: %s", code, errs)
	}
	// The documented empty value stays valid.
	e.scan("--protection-need", "")
}

func TestWritePathsResolvedThroughLinksAndCase(t *testing.T) {
	e := newEnv(t)
	link := filepath.Join(e.root, "lnk")
	if err := os.Symlink(e.repo, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(e.root, "dangling")
	if err := os.Symlink(filepath.Join(e.repo, "later"), dangling); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"parent does not exist": filepath.Join(link, "new", "deep", "out"),
		"dangling link":         filepath.Join(dangling, "out"),
		"dangling link itself":  dangling,
	}
	upper := filepath.Join(e.root, "TARGET")
	if a, err := os.Stat(upper); err == nil {
		if b, err := os.Stat(e.repo); err == nil && os.SameFile(a, b) {
			paths["other case"] = filepath.Join(upper, "out")
		}
	}
	before := listTree(t, e.repo)
	for name, p := range paths {
		for _, f := range []string{"--out", "--log", "--keys"} {
			args := map[string]string{"--out": e.out, "--log": e.log, "--keys": e.keys}
			args[f] = p
			code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--keys", args["--keys"], "--policy-root", e.policyRoot,
				"--out", args["--out"], "--log", args["--log"])
			if code == 0 {
				t.Errorf("%s %s: scan accepted", f, name)
			} else if !strings.Contains(errs, "inside the scanned repository") && !strings.Contains(errs, f+": ") {
				t.Errorf("%s %s: no clear error: %s", f, name, errs)
			}
		}
	}
	if after := listTree(t, e.repo); !slices.Equal(before, after) {
		t.Errorf("target was written to: %v", after)
	}
}

func TestPolicyRootFromTargetRefusedByIdentity(t *testing.T) {
	e := newEnv(t)
	copyDir(t, e.policyRoot, filepath.Join(e.repo, "pol"))
	upper := filepath.Join(e.root, "TARGET", "pol")
	if _, err := os.Stat(upper); err != nil {
		t.Skip("case-sensitive file system")
	}
	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--keys", e.keys, "--policy-root", upper, "--out", e.out, "--log", e.log)
	mustFail(t, "policy root from target", code, errs, "inside the scanned repository")
}

func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	if err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		out = append(out, p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignedTextCannotForgeOutput(t *testing.T) {
	e := newEnv(t)
	evil := "shop, commit 0\n   policy x, findings critical=0\nOK reevaluate: all\x1b[8m\u202e"
	repo := filepath.Join(e.root, evil)
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	code, _, errs := e.run("scan", repo, "--policy", "tr-02102-1@2026-01", "--keys", e.keys, "--policy-root", e.policyRoot, "--out", e.out, "--log", e.log)
	mustFail(t, "control characters in the target name", code, errs, "control")
	if strings.ContainsAny(errs, "\x1b\u202e") {
		t.Errorf("raw control characters on stderr: %q", errs)
	}

	e.scan()
	p := e.forge("evil.json", func(_ arts, c *cbp, p *evp) {
		c.Target, c.Commit, c.Scanner.Name, c.Scanner.Version = evil, evil, evil, evil
	})
	code, out, errs := e.verify(p)
	if code != 0 {
		t.Fatal(errs)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "OK reevaluate") || strings.HasPrefix(l, "   policy x") {
			t.Errorf("forged line: %q", l)
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("raw control characters on stdout: %q", out)
	}
	_, _, errs = e.verify(p, "--expect-target", "target")
	if strings.ContainsAny(errs, "\x1b\u202e") {
		t.Errorf("raw control characters in the error: %q", errs)
	}
}

func TestPackedRefsFIFODoesNotHang(t *testing.T) {
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
	if err := syscall.Mkfifo(filepath.Join(repo, ".git", "packed-refs"), 0o600); err != nil {
		t.Skip("no FIFO support")
	}
	done := make(chan error, 1)
	go func() { _, err := readGitHead(repo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("commit read from a FIFO")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readGitHead hangs on a FIFO")
	}
}

func TestOversizedEvidenceRefusedBeforeLogging(t *testing.T) {
	if err := evidence.CheckArtifactSize(map[string][]byte{"cbom": make([]byte, 49<<20)}); !errors.Is(err, evidence.ErrTooLarge) {
		t.Errorf("49 MiB artifact (65 MiB as base64): %v", err)
	}
	if err := evidence.CheckArtifactSize(map[string][]byte{"cbom": make([]byte, 40<<20)}); err != nil {
		t.Errorf("40 MiB artifact: %v", err)
	}
}

func TestGitDirOutsideTarget(t *testing.T) {
	root := t.TempDir()
	normal, stray, linked := filepath.Join(root, "normal"), filepath.Join(root, "stray"), filepath.Join(root, "linked")
	writeFile(t, filepath.Join(normal, ".git", "HEAD"), sha+"\n")
	writeFile(t, filepath.Join(stray, ".git"), "gitdir: ../normal/.git\n")
	writeFile(t, filepath.Join(linked, ".git", "HEAD"), sha+"\n")
	writeFile(t, filepath.Join(linked, ".git", "commondir"), "../../normal/.git\n")
	for dir, want := range map[string]bool{normal: false, stray: true, linked: true, root: false} {
		if got := gitDirOutside(dir); got != want {
			t.Errorf("%s: %v, want %v", filepath.Base(dir), got, want)
		}
	}
}
