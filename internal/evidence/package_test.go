package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/verify"
)

func TestPackageAgreesWithVerifyBundle(t *testing.T) {
	e := newTestEnv(t)
	run := e.run(t)
	e.closeLog(t)
	cp, tiles := readVerifiedLog(t, e.logDir, run.bundle, e.ver)
	wrongPEM := otherPublicPEM(t)
	pkg := mustPackage(t, run.bundle, cp, tiles)
	keys := publicPEM(t, e.keyDir)
	goodIn := verifyRequest(t, string(pkg), keys, nil, "", false)
	ver, err := VerifyBundle(context.Background(), run.bundle, e.logDir, e.ver)
	if err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
	got := decodeResult(t, verify.VerifyJSON(goodIn))
	if !got.OK || got.Legacy != ver.Legacy || got.CBOM != ver.CBOMDigest || got.Result != ver.ResultDigest || got.Report != ver.ReportDigest || got.Decisions != len(ver.Decisions) {
		t.Fatalf("package %+v, bundle legacy=%v cbom=%s result=%s report=%s decisions=%d", got, ver.Legacy, ver.CBOMDigest, ver.ResultDigest, ver.ReportDigest, len(ver.Decisions))
	}
	if !ver.Time.IsZero() || got.Time != "" {
		t.Fatalf("time package %q verified %s", got.Time, ver.Time)
	}

	// A PEM stored in the package is not a trusted key. The input key is.
	badKeys := keys
	badKeys.ed = string(wrongPEM)
	bad := decodeResult(t, verify.VerifyJSON(verifyRequest(t, string(pkg), badKeys, nil, "", false)))
	if bad.OK || !strings.Contains(bad.Error, ErrBadSignature.Error()) && !strings.Contains(bad.Error, ErrMissingSignature.Error()) {
		t.Fatalf("package PEM was trusted or the error lost the sentinel: %+v", bad)
	}

	cv, err := fnote.VKeyToCosignatureV1(strings.TrimSpace(readText(t, e.keyDir, CheckpointVKey)))
	if err != nil {
		t.Fatal(err)
	}
	wit := decodeResult(t, verify.VerifyJSON(verifyRequest(t, string(pkg), keys, []string{cv}, "", false)))
	if wit.OK || !strings.Contains(wit.Error, ErrWitnessNotIndependent.Error()) {
		t.Fatalf("log key as witness: %+v", wit)
	}

	parsed, err := verify.ParsePackage(pkg)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Bundle = flipLetter(t, parsed.Bundle)
	mutPkg, err := parsed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	mutIn := verifyRequest(t, string(mutPkg), keys, nil, "", false)
	mut := decodeResult(t, verify.VerifyJSON(mutIn))
	if _, err := VerifyBundle(context.Background(), []byte(parsed.Bundle), e.logDir, e.ver); err == nil || mut.OK {
		t.Fatalf("flipped bundle accepted: verify %v json %+v", err, mut)
	}
	if !strings.Contains(mut.Error, "evidence:") {
		t.Fatalf("flipped error: %+v", mut)
	}

	// A tile the verifier does not fetch cannot ride along. Flipping its
	// bytes must not leave ok true.
	extra := append([]verify.Tile{}, tiles...)
	extra = append(extra, verify.Tile{Path: "untrusted/note", Bytes: []byte("abcdefghij")})
	extraPkg := mustPackage(t, run.bundle, cp, extra)
	unread := decodeResult(t, verify.VerifyJSON(verifyRequest(t, string(extraPkg), keys, nil, "", false)))
	if unread.OK || !strings.Contains(unread.Error, "unread tile") {
		t.Fatalf("unread tile: %+v", unread)
	}
	extra[len(extra)-1].Bytes = []byte("Xbcdefghij")
	flippedTile := mustPackage(t, run.bundle, cp, extra)
	unreadFlip := decodeResult(t, verify.VerifyJSON(verifyRequest(t, string(flippedTile), keys, nil, "", false)))
	if unreadFlip.OK || !strings.Contains(unreadFlip.Error, "unread tile") {
		t.Fatalf("flipped unread tile: %+v", unreadFlip)
	}

	// Drop every log tile. A planted PEM is not a tile the verifier reads.
	kept := []verify.Tile{{
		Path:  "untrusted/ed25519.pub",
		Bytes: []byte(readText(t, e.keyDir, Ed25519PubFile)),
	}}
	missing, err := verify.BuildPackage(run.bundle, cp, kept, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	miss := decodeResult(t, verify.VerifyJSON(verifyRequest(t, string(missing), keys, nil, "", false)))
	if miss.OK || !strings.Contains(miss.Error, ErrLogRead.Error()) && !strings.Contains(miss.Error, ErrInclusionProof.Error()) && !strings.Contains(miss.Error, ErrConsistencyProof.Error()) {
		t.Fatalf("missing tile: %+v", miss)
	}

	native, wasm := buildVerifierBins(t)
	nativeOut := runJSON(t, native, goodIn)
	wasmOut := runJSON(t, wasm, goodIn)
	if !bytes.Equal(nativeOut, wasmOut) {
		t.Fatal("wasm good package disagrees with native")
	}
	// The wasm command adds decision results after package integrity.
	// Integrity fields stay those of VerifyJSON; the two binaries stay equal.
	integrity := decodeResult(t, verify.VerifyJSON(goodIn))
	nativeGot := decodeResult(t, nativeOut)
	if nativeGot.OK != integrity.OK || nativeGot.Time != integrity.Time || nativeGot.CBOM != integrity.CBOM || nativeGot.Result != integrity.Result || nativeGot.Report != integrity.Report || nativeGot.Decisions != integrity.Decisions {
		t.Fatalf("integrity fields native %+v VerifyJSON %+v", nativeGot, integrity)
	}
	nativeMut := decodeResult(t, runJSON(t, native, mutIn))
	wasmMut := decodeResult(t, runJSON(t, wasm, mutIn))
	if nativeMut.OK || wasmMut.OK || nativeMut.Code == "" || wasmMut.Code == "" || nativeMut.Code != wasmMut.Code {
		t.Fatalf("wasm corrupted package disagrees with native: native code %q wasm code %q", nativeMut.Code, wasmMut.Code)
	}
}

type pemSet struct{ ed, ml, vkey string }

func publicPEM(t *testing.T, dir string) pemSet {
	t.Helper()
	return pemSet{
		ed:   readText(t, dir, Ed25519PubFile),
		ml:   readText(t, dir, MLDSA65PubFile),
		vkey: strings.TrimSpace(readText(t, dir, CheckpointVKey)),
	}
}

func otherPublicPEM(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	if err := GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	return []byte(readText(t, dir, Ed25519PubFile))
}

func readText(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pathRecorder collects the log paths a successful verification actually reads.
type pathRecorder struct {
	dirFetcher
	seen map[string]struct{}
}

func (p pathRecorder) Read(ctx context.Context, path string) ([]byte, error) {
	b, err := p.dirFetcher.Read(ctx, path)
	if err == nil {
		p.seen[path] = struct{}{}
	}
	return b, err
}

// readVerifiedLog returns the checkpoint and the tiles verification fetched.
// Files the verifier does not read, such as .state and a stale partial tile,
// are not part of the package.
func readVerifiedLog(t *testing.T, dir string, bundle []byte, v *Verifier) ([]byte, []verify.Tile) {
	t.Helper()
	seen := map[string]struct{}{}
	rec := pathRecorder{dirFetcher: dirFetcher{root: dir}, seen: seen}
	if _, err := verify.Verify(context.Background(), bundle, rec, v); err != nil {
		t.Fatalf("record tiles: %v", err)
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var cp []byte
	var tiles []verify.Tile
	for _, p := range paths {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		if p == layout.CheckpointPath {
			cp = b
			continue
		}
		tiles = append(tiles, verify.Tile{Path: p, Bytes: b})
	}
	if len(cp) == 0 || len(tiles) == 0 {
		t.Fatalf("recorded checkpoint %d tiles %d", len(cp), len(tiles))
	}
	return cp, tiles
}

func mustPackage(t *testing.T, bundle, cp []byte, tiles []verify.Tile) []byte {
	t.Helper()
	pkg, err := verify.BuildPackage(bundle, cp, tiles, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func verifyRequest(t *testing.T, pkg string, keys pemSet, witnesses []string, trustRoot string, legacy bool) []byte {
	t.Helper()
	if witnesses == nil {
		witnesses = []string{}
	}
	raw, err := json.Marshal(map[string]any{
		"package":     pkg,
		"ed25519":     keys.ed,
		"mldsa65":     keys.ml,
		"checkpoint":  keys.vkey,
		"witnesses":   witnesses,
		"trustRoot":   trustRoot,
		"allowLegacy": legacy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type jsonResult struct {
	OK        bool   `json:"ok"`
	Legacy    bool   `json:"legacy"`
	Time      string `json:"time"`
	CBOM      string `json:"cbom"`
	Result    string `json:"result"`
	Report    string `json:"report"`
	Decisions int    `json:"decisions"`
	Error     string `json:"error"`
	Code      string `json:"code"`
}

func decodeResult(t *testing.T, raw []byte) jsonResult {
	t.Helper()
	var got jsonResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("result %q: %v", raw, err)
	}
	return got
}

func flipLetter(t *testing.T, s string) string {
	t.Helper()
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c < 'z' {
			b[i] = c + 1
			return string(b)
		}
	}
	t.Fatal("bundle has no letter to flip")
	return ""
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "../.."))
}

func buildVerifierBins(t *testing.T) (native, wasm string) {
	t.Helper()
	dir := t.TempDir()
	root := moduleRoot(t)
	native = filepath.Join(dir, "pqtrail-wasm")
	wasm = filepath.Join(dir, "pqtrail.wasm")
	build := func(out string, extra []string) {
		t.Helper()
		cmd := exec.Command("go", "build", "-o", out, "./cmd/pqtrail-wasm")
		cmd.Dir = root
		env := os.Environ()
		filtered := env[:0]
		for _, e := range env {
			name, _, _ := strings.Cut(e, "=")
			if name == "GOOS" || name == "GOARCH" || name == "GOTOOLCHAIN" || name == "GOFLAGS" {
				continue
			}
			filtered = append(filtered, e)
		}
		cmd.Env = append(filtered, "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
		cmd.Env = append(cmd.Env, extra...)
		if outb, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", out, err, outb)
		}
	}
	build(native, nil)
	build(wasm, []string{"GOOS=js", "GOARCH=wasm"})
	return native, wasm
}

func wasmRunner(t *testing.T) string {
	t.Helper()
	goroot := strings.TrimSpace(os.Getenv("GOROOT"))
	if goroot == "" {
		out, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			t.Fatal(err)
		}
		goroot = strings.TrimSpace(string(out))
	}
	for _, p := range []string{
		filepath.Join(goroot, "misc/wasm/go_js_wasm_exec"),
		filepath.Join(goroot, "lib/wasm/go_js_wasm_exec"),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Fatal("go_js_wasm_exec is not in GOROOT")
	return ""
}

func runJSON(t *testing.T, bin string, in []byte) []byte {
	t.Helper()
	var cmd *exec.Cmd
	if strings.HasSuffix(bin, ".wasm") {
		cmd = exec.Command(wasmRunner(t), bin)
		// The js/wasm runtime copies the environment into a fixed buffer.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	} else {
		cmd = exec.Command(bin)
	}
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v\n%s", bin, err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("%s stderr: %s", bin, stderr.String())
	}
	return stdout.Bytes()
}
