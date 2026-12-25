package main

import (
	"maps"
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
)

const (
	firstWitness  = "witness.example/w1"
	secondWitness = "witness.example/w2"
)

// newTwoWitnessFixture is newApplyFixture with a trust file that lists two
// witnesses. Only the first one has seen the log so far.
func newTwoWitnessFixture(t *testing.T) applyFixture {
	t.Helper()
	return newApplyFixtureWith(t, func(w *applyWitness) {
		second := startWitnessForLog(t, t.TempDir(), w.keys, secondWitness)
		w.second = &second
	})
}

// both are the flags that add the second witness to those of apply.
func (f applyFixture) both() []string {
	return []string{"--witness", f.wit.second.vkey, "--witness-url", f.wit.second.url}
}

// The first witness has seen the revocation, the second has not and cosigns the
// copy from before it. Whoever asks only the second must not get through.
func TestMigrateApplyNeedsEveryWitnessOfTheTrustFile(t *testing.T) {
	f := newTwoWitnessFixture(t)
	real, stale := f.wit.logDir, filepath.Join(f.root, "copy")
	if err := os.CopyFS(stale, os.DirFS(real)); err != nil {
		t.Fatal(err)
	}
	f.revokeInLog(t, f.request(t))

	f.wit.logDir = stale
	alone := f
	alone.wit.vkey, alone.wit.url = f.wit.second.vkey, f.wit.second.url
	code, out, errs := alone.apply(t)
	if code != 1 || !strings.Contains(errs, firstWitness) || strings.Contains(errs, secondWitness) {
		t.Errorf("second witness alone: exit %d, want 1 and only %s named\n%s\n%s", code, firstWitness, errs, out)
	}
	f.wantUnpatched(t)
	code, out, errs = f.apply(t, f.both()...)
	if code != 1 || !strings.Contains(errs, notFresh) || !strings.Contains(errs, firstWitness) || strings.Contains(errs, secondWitness) {
		t.Errorf("stale copy: exit %d, want 1 with %q and only %s named\n%s\n%s", code, notFresh, firstWitness, errs, out)
	}
	f.wantUnpatched(t)
	f.wit.logDir = real
	if code, _, errs := f.apply(t, f.both()...); code != 1 || !strings.Contains(errs, "revoked in log") {
		t.Errorf("real log: exit %d, want 1 with the revocation\n%s", code, errs)
	}
	f.wantUnpatched(t)
}

// Each refusal names the witness, writes nothing and leaves the approval
// usable.
func TestMigrateApplyNamesTheMissingWitness(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	f := newTwoWitnessFixture(t)
	first, second := f.wit, *f.wit.second
	for _, tc := range []struct {
		name string
		more []string
		late time.Duration // how far the clock of the second witness is off
		code int
		want []string
		not  string
	}{
		{name: "second not given", code: 1, want: []string{notFresh, secondWitness}, not: firstWitness},
		{name: "first given twice", more: []string{"--witness", first.vkey, "--witness-url", first.url}, code: 2, want: []string{"--witness", firstWitness}},
		{name: "second without an address", more: []string{"--witness", second.vkey}, code: 2, want: []string{"--witness-url"}},
		{name: "second does not answer", more: []string{"--witness", second.vkey, "--witness-url", gone.URL}, code: 1, want: []string{unreachable, secondWitness}, not: firstWitness},
		// The cosignature of the first witness is fresh and must not cover for this one.
		{name: "second gives an old time", more: f.both(), late: -2 * time.Hour, code: 1, want: []string{notFresh, secondWitness}, not: firstWitness},
		{name: "second at the address of the first", more: []string{"--witness", second.vkey, "--witness-url", first.url}, code: 1, want: []string{secondWitness}, not: firstWitness},
	} {
		second.clock.Store(int64(tc.late))
		code, out, errs := f.apply(t, tc.more...)
		if code != tc.code {
			t.Errorf("%s: exit %d, want %d\n%s\n%s", tc.name, code, tc.code, errs, out)
		}
		for _, want := range tc.want {
			if !strings.Contains(errs, want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, errs)
			}
		}
		if tc.not != "" && strings.Contains(errs, tc.not) {
			t.Errorf("%s: names %s, which did cosign:\n%s", tc.name, tc.not, errs)
		}
		f.wantUnpatched(t)
	}
	second.clock.Store(0)
	if code, _, errs := f.apply(t, f.both()...); code != 0 {
		t.Fatalf("both witnesses, after the refusals: exit %d\n%s", code, errs)
	}
	f.wantPatched(t)
}

// The first witness knows the revocation and cosigns the real log. Then the
// copy from before the revocation takes the log's place, and the second
// witness, which has seen neither, cosigns that.
func TestMigrateApplyRefusesALogSwappedBetweenWitnesses(t *testing.T) {
	f := newTwoWitnessFixture(t)
	real, stale := f.wit.logDir, filepath.Join(f.root, "copy")
	if err := os.CopyFS(stale, os.DirFS(real)); err != nil {
		t.Fatal(err)
	}
	f.revokeInLog(t, f.request(t))
	target, err := url.Parse(f.wit.url)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	proxy := httputil.NewSingleHostReverseProxy(target)
	swapping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := httptest.NewRecorder()
		proxy.ServeHTTP(answer, r)
		if answer.Code == http.StatusOK {
			once.Do(func() {
				if err := os.Rename(real, real+".aside"); err != nil {
					t.Error(err)
				}
				if err := os.Rename(stale, real); err != nil {
					t.Error(err)
				}
			})
		}
		maps.Copy(w.Header(), answer.Header())
		w.WriteHeader(answer.Code)
		_, _ = w.Write(answer.Body.Bytes())
	}))
	t.Cleanup(swapping.Close)
	f.wit.url = swapping.URL
	if code, out, errs := f.apply(t, f.both()...); code != 1 || !strings.Contains(errs, notFresh) {
		t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, notFresh, errs, out)
	}
	f.wantUnpatched(t)
}

// The approval has to be valid at the time of every witness. The order in which
// they are given does not choose the time.
func TestMigrateApplyJudgesTheApprovalAtEveryWitnessTime(t *testing.T) {
	f := newTwoWitnessFixture(t)
	first, second := f.wit, *f.wit.second
	second.clock.Store(int64(90 * 24 * time.Hour))
	for name, order := range map[string][2]applyWitness{"late time last": {first, second}, "late time first": {second, first}} {
		f.wit.vkey, f.wit.url = order[0].vkey, order[0].url
		code, out, errs := f.apply(t, "--witness", order[1].vkey, "--witness-url", order[1].url, "--max-age", "2400h")
		if code != 1 || !strings.Contains(errs, "expired") {
			t.Errorf("%s: exit %d, want 1 with the expired approval\n%s\n%s", name, code, errs, out)
		}
	}
	f.wantUnpatched(t)
}
