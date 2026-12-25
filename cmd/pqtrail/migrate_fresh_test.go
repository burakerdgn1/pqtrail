package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

const (
	notFresh    = "log checkpoint not fresh"
	unreachable = "witness unreachable"
)

// revoke --log shows the revocation to the witness, and the witness does not
// cosign a smaller log after that. A copy from before the revocation is refused
// however young it is.
func TestMigrateApplyRefusesAStaleLogCopy(t *testing.T) {
	f := newApplyFixture(t)
	real, stale := f.wit.logDir, filepath.Join(f.root, "copy")
	if err := os.CopyFS(stale, os.DirFS(real)); err != nil {
		t.Fatal(err)
	}
	f.revokeInLog(t, f.request(t))

	f.wit.logDir = stale
	code, out, errs := f.apply(t)
	if code != 1 || !strings.Contains(errs, notFresh) {
		t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, notFresh, errs, out)
	}
	f.wantUnpatched(t)
	f.wit.logDir = real
	if code, _, errs := f.apply(t); code != 1 || !strings.Contains(errs, "revoked in log") {
		t.Errorf("with the real log: exit %d, want 1 with the revocation\n%s", code, errs)
	}
	f.wantUnpatched(t)
}

// A copy that grew by other entries is as long as the real log, but the witness
// finds no consistency proof for it.
func TestMigrateApplyRefusesAForkOfTheLog(t *testing.T) {
	f := newApplyFixture(t)
	fork := filepath.Join(f.root, "fork")
	if err := os.CopyFS(fork, os.DirFS(f.wit.logDir)); err != nil {
		t.Fatal(err)
	}
	request := f.request(t)
	f.revokeInLog(t, request)

	f.wit.logDir = fork
	for range 2 { // as long as the real log, then longer
		if _, err := logAppend(t.Context(), f.wit, f.otherRequest(t))(t.Context()); err != nil {
			t.Fatal(err)
		}
		if code, out, errs := f.apply(t); code != 1 || !strings.Contains(errs, notFresh) {
			t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, notFresh, errs, out)
		}
		f.wantUnpatched(t)
	}
}

// Freshness comes from the cosignature that apply gets, never from a kept one.
func TestMigrateApplyNeedsAFreshCosignature(t *testing.T) {
	setAside := func(t *testing.T, f applyFixture) {
		if err := os.Rename(filepath.Join(f.wit.logDir, evidence.WitnessedDir), filepath.Join(f.root, "aside")); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		stamped time.Duration // the witness clock at the consumption
		live    time.Duration // and at the apply
		prepare func(t *testing.T, f applyFixture)
		args    []string
		code    int
		want    string
	}{
		{name: "just consumed"},
		{name: "consumed two hours ago", stamped: -2 * time.Hour},
		{name: "consumed long before --max-age", stamped: -10 * time.Minute, args: []string{"--max-age", "1m"}},
		{name: "no kept checkpoint", prepare: setAside},
		{name: "kept from a witness outside the trust file",
			prepare: func(t *testing.T, f applyFixture) {
				setAside(t, f)
				foreign := startWitnessForLog(t, t.TempDir(), f.wit.keys, "witness.example/foreign")
				keepCosigned(t, f.wit.logDir, f.wit.keys, foreign.vkey, foreign.url)
			}},
		{name: "witness clock behind", stamped: -2 * time.Hour, live: -2 * time.Hour, code: 1, want: notFresh},
		{name: "witness clock ahead", live: 2 * time.Hour, code: 1, want: notFresh},
		{name: "witness clock off by more than the default", live: 6 * time.Minute, code: 1, want: notFresh},
		{name: "witness clock off by less than --max-age", live: 6 * time.Minute, args: []string{"--max-age", "10m"}},
		{name: "zero --max-age", args: []string{"--max-age", "0s"}, code: 2, want: "--max-age"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newApplyFixtureAt(t, tc.stamped)
			f.wit.clock.Store(int64(tc.live))
			if tc.prepare != nil {
				tc.prepare(t, f)
			}
			code, out, errs := f.apply(t, tc.args...)
			if code != tc.code || !strings.Contains(errs, tc.want) {
				t.Fatalf("exit %d, want %d with %q\n%s\n%s", code, tc.code, tc.want, errs, out)
			}
			if tc.code == 0 {
				f.wantPatched(t)
				return
			}
			f.wantUnpatched(t)
		})
	}
}

// A refusal comes before the claim: it does not use the approval up.
func TestApplyWithoutTheWitnessDoesNotUseTheApprovalUp(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down for maintenance", http.StatusBadGateway)
	}))
	t.Cleanup(broken.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	f := newApplyFixture(t)
	real := f.wit.url
	for name, addr := range map[string]string{"nobody listens": gone.URL, "a proxy without its witness": broken.URL} {
		f.wit.url = addr
		if code, out, errs := f.apply(t); code != 1 || !strings.Contains(errs, unreachable) || strings.Contains(errs, notFresh) {
			t.Errorf("%s: exit %d, want 1 with %q\n%s\n%s", name, code, unreachable, errs, out)
		}
		f.wantUnpatched(t)
	}
	f.wit.url = real
	if code, _, errs := f.apply(t); code != 0 {
		t.Fatalf("apply after the refusals: exit %d\n%s", code, errs)
	}
	f.wantPatched(t)
}

func TestRevokeShowsTheLogToTheWitness(t *testing.T) {
	f := newApplyFixture(t)
	before := f.wit.seen(t)
	f.revokeInLog(t, f.request(t))
	if after := f.wit.seen(t); before == 0 || after != before+1 {
		t.Errorf("the witness has seen %d entries, then %d; want one more", before, after)
	}
}

// The witness must learn of a logged revocation also when --out is taken.
func TestRevokeShowsTheLogToTheWitnessWithoutAnOutputFile(t *testing.T) {
	f := newApplyFixture(t)
	if err := os.WriteFile(filepath.Join(f.root, "revocation.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := f.wit.seen(t)
	code, _, errs := f.revoke(t, f.trust.approverDir, f.request(t), "--witness-url", f.wit.url, "--witness", f.wit.vkey)
	if code != 1 || !strings.Contains(errs, "revocation.json") {
		t.Errorf("exit %d, want 1 for the existing file\n%s", code, errs)
	}
	if after := f.wit.seen(t); after != before+1 {
		t.Errorf("the witness has seen %d entries, then %d; want one more", before, after)
	}
}

// A server on the same log can show the witness a longer log after this
// command has read its checkpoint. That is no stale copy.
func TestCosigningIsRetriedWhenTheLogGrew(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, f applyFixture)
	}{
		{"revoke", func(t *testing.T, f applyFixture) { f.revokeInLog(t, f.request(t)) }},
		{"apply", func(t *testing.T, f applyFixture) {
			if code, _, errs := f.apply(t); code != 0 {
				t.Errorf("exit %d\n%s", code, errs)
			}
			f.wantPatched(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t)
			direct, other := f.wit, f.otherRequest(t)
			target, err := url.Parse(direct.url)
			if err != nil {
				t.Fatal(err)
			}
			var first sync.Once
			proxy := httputil.NewSingleHostReverseProxy(target)
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				first.Do(func() {
					if _, err := logAppend(t.Context(), direct, other)(t.Context()); err != nil {
						t.Error(err)
						return
					}
					keepCosigned(t, direct.logDir, direct.keys, direct.vkey, direct.url)
				})
				proxy.ServeHTTP(w, r)
			}))
			t.Cleanup(hs.Close)
			f.wit.url = hs.URL
			tc.run(t, f)
			if seen, logged := f.wit.seen(t), logEntryCount(t, f.wit); seen != uint64(logged) {
				t.Errorf("the witness has seen %d of %d entries", seen, logged)
			}
		})
	}
}

func TestStaleLogDoesNotUseTheApprovalUp(t *testing.T) {
	f := newApplyFixture(t)
	real, stale := f.wit.logDir, filepath.Join(f.root, "copy")
	if err := os.CopyFS(stale, os.DirFS(real)); err != nil {
		t.Fatal(err)
	}
	if _, err := logAppend(t.Context(), f.wit, f.otherRequest(t))(t.Context()); err != nil {
		t.Fatal(err)
	}
	keepCosigned(t, real, f.wit.keys, f.wit.vkey, f.wit.url)
	f.wit.logDir = stale
	if code, _, errs := f.apply(t); code != 1 || !strings.Contains(errs, notFresh) {
		t.Fatalf("exit %d, want 1 with %q\n%s", code, notFresh, errs)
	}
	f.wantUnpatched(t)
	f.wit.logDir = real
	if code, _, errs := f.apply(t); code != 0 {
		t.Fatalf("apply after the refusal: exit %d\n%s", code, errs)
	}
	f.wantPatched(t)
}

// A trust file that lists witnesses makes them part of a revocation. Without
// one, the command must not log anything and look successful.
func TestRevokeNeedsAWitnessOfTheTrustFile(t *testing.T) {
	f := newApplyFixture(t)
	request := f.request(t)
	foreign := startWitnessForLog(t, t.TempDir(), f.wit.keys, "witness.example/foreign")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no witness", nil, 2, "--witness"},
		{"url only", []string{"--witness-url", f.wit.url}, 2, "--witness"},
		{"key only", []string{"--witness", f.wit.vkey}, 2, "--witness-url"},
		{"not in the trust file", []string{"--witness-url", foreign.url, "--witness", foreign.vkey}, 1, "timeSources"},
	} {
		before := logEntryCount(t, f.wit)
		code, _, errs := f.revoke(t, f.trust.approverDir, request, tc.args...)
		if code != tc.code || !strings.Contains(errs, tc.want) {
			t.Errorf("%s: exit %d, want %d with %q\n%s", tc.name, code, tc.code, tc.want, errs)
		}
		if after := logEntryCount(t, f.wit); after != before {
			t.Errorf("%s: the refused command logged %d entries", tc.name, after-before)
		}
	}
}

// The entry cannot be taken back, so the command keeps it, says that the
// witness has not seen it, and fails.
func TestRevokeFailsWhenTheWitnessHasNotSeenIt(t *testing.T) {
	f := newApplyFixture(t)
	before := logEntryCount(t, f.wit)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	code, _, errs := f.revoke(t, f.trust.approverDir, f.request(t), "--witness-url", gone.URL, "--witness", f.wit.vkey)
	if code != 1 || !strings.Contains(errs, unreachable) || !strings.Contains(errs, "is in the log") {
		t.Errorf("exit %d, want 1 with %q\n%s", code, unreachable, errs)
	}
	if after := logEntryCount(t, f.wit); after != before+1 {
		t.Errorf("%d entries, then %d; want one more", before, after)
	}
	if _, err := os.Stat(filepath.Join(f.root, "revocation.json")); err != nil {
		t.Errorf("the logged envelope was not written: %v", err)
	}
	if code, _, errs := f.apply(t); code != 1 || !strings.Contains(errs, "revoked in log") {
		t.Errorf("apply: exit %d, want 1 with the revocation\n%s", code, errs)
	}
}

// apply asks every witness of the trust file, but only the one that was asked
// here knows of the revocation.
func TestRevokeWarnsOfOtherWitnesses(t *testing.T) {
	f := newApplyFixture(t)
	signer, err := evidence.LoadSigner(f.wit.keys)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(t.Context(), f.wit.logDir, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lg.Close(context.Background()) })
	d := newDecisionFlags("revoke")
	if err := d.fs.Parse([]string{"--log-keys", f.wit.keys, "--witness", f.wit.vkey, "--witness-url", f.wit.url}); err != nil {
		t.Fatal(err)
	}
	own := strings.TrimSpace(string(mustRead(t, f.wit.vkey)))
	for _, tc := range []struct {
		eligible []string
		warned   bool
	}{{[]string{own}, false}, {[]string{own, "another"}, true}} {
		var warn strings.Builder
		show, err := revocationWitness(d, trust.WitnessPolicy{Required: 1, Eligible: tc.eligible}, lg, &warn)
		if err != nil {
			t.Fatal(err)
		}
		if err := show(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(warn.String(), "1 other witnesses of the trust file have not seen this revocation"); got != tc.warned {
			t.Errorf("%d witnesses: warning %q", len(tc.eligible), warn.String())
		}
	}
}

func (f applyFixture) wantPatched(t *testing.T) {
	t.Helper()
	if got := string(mustRead(t, filepath.Join(f.repo, "hash.js"))); got != fixtureNew {
		t.Errorf("file %q", got)
	}
}

// seen is the size of the log at the witness's last cosignature.
func (w applyWitness) seen(t *testing.T) uint64 {
	t.Helper()
	var state struct {
		Logs map[string]struct {
			Size uint64 `json:"size"`
		} `json:"logs"`
	}
	if err := json.Unmarshal(mustRead(t, filepath.Join(filepath.Dir(w.vkey), "state.json")), &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Logs) > 1 {
		t.Fatalf("the witness knows %d logs", len(state.Logs))
	}
	for _, head := range state.Logs {
		return head.Size
	}
	return 0
}

func logEntryCount(t *testing.T, w applyWitness) int {
	t.Helper()
	entries, err := logEntries(t.Context(), w.logDir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// resetWitness starts the witness of w again with an empty state.
func resetWitness(t *testing.T, w applyWitness) string {
	t.Helper()
	key, err := witness.LoadKey(filepath.Dir(w.vkey))
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(w.keys)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := witness.NewServer(witness.Config{Key: key, Logs: []*evidence.Verifier{logVer}, StatePath: filepath.Join(t.TempDir(), "state.json"), Init: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs.URL
}
