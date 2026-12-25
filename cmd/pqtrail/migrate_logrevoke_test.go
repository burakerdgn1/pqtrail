package main

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
)

// The database is not the only place a revocation can be in: revoke --log
// writes the log alone, and a restored backup may be older than the log.
func TestMigrateApplySearchesTheLogForRevocations(t *testing.T) {
	for _, tc := range []struct {
		name  string
		log   func(t *testing.T, f applyFixture)
		want  string
		again string
	}{
		{name: "revoked in the log only", want: "revoked in log", again: "revoked in log",
			log: func(t *testing.T, f applyFixture) { f.revokeInLog(t, f.request(t)) }},
		{name: "another request revoked",
			log: func(t *testing.T, f applyFixture) { f.revokeInLog(t, f.otherRequest(t)) }},
		{name: "revoked by someone who may not",
			log: func(t *testing.T, f applyFixture) { f.revokeInLogBy(t, f.trust.weakDir, f.request(t)) }},
		{name: "log entry changed", want: "searching the log for revocations", again: "searching the log for revocations",
			log: func(t *testing.T, f applyFixture) {
				f.revokeInLog(t, f.request(t))
				changeLogEntry(t, f.wit.logDir)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t)
			tc.log(t, f)
			code, out, errs := f.apply(t)
			got := string(mustRead(t, filepath.Join(f.repo, "hash.js")))
			if tc.want == "" {
				if code != 0 || got != fixtureNew {
					t.Fatalf("exit %d, file %q\n%s\n%s", code, got, errs, out)
				}
				return
			}
			if code != 1 || !strings.Contains(errs, tc.want) {
				t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, tc.want, errs, out)
			}
			if got != fixtureOld {
				t.Errorf("refused apply changed the tree: %q", got)
			}
			// The refusal comes before the claim, so it does not use it up.
			if code, _, errs := f.apply(t); code != 1 || !strings.Contains(errs, tc.again) {
				t.Errorf("second apply: exit %d, want 1 with %q\n%s", code, tc.again, errs)
			}
		})
	}
}

// The searched log must be the one that holds the consumption. Otherwise a
// mistyped --log would find no revocation in an empty log.
func TestMigrateApplyNeedsTheLogOfTheConsumption(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, f applyFixture, dir string)
		want    string
	}{
		{"missing log", func(*testing.T, applyFixture, string) {}, "no log in"},
		{"empty log of the same key", func(t *testing.T, f applyFixture, dir string) {
			signer, err := evidence.LoadSigner(f.wit.keys)
			if err != nil {
				t.Fatal(err)
			}
			lg, err := evidence.OpenLog(t.Context(), dir, signer)
			if err != nil {
				t.Fatal(err)
			}
			if err := lg.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
		}, "does not hold the consumption"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A witness that knows the log would refuse the empty one itself.
			f := newApplyFixtureWith(t, func(w *applyWitness) { w.unstamped = true })
			f.revokeInLog(t, f.request(t))
			f.wit.url = resetWitness(t, f.wit) // one that has not seen the revocation
			real := f.wit.logDir
			f.wit.logDir = filepath.Join(f.root, "other-log")
			tc.prepare(t, f, f.wit.logDir)
			code, out, errs := f.apply(t)
			if code != 1 || !strings.Contains(errs, tc.want) {
				t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, tc.want, errs, out)
			}
			if got := string(mustRead(t, filepath.Join(f.repo, "hash.js"))); got != fixtureOld {
				t.Errorf("refused apply changed the tree: %q", got)
			}
			if _, err := os.Stat(f.wit.logDir); tc.name == "missing log" && !os.IsNotExist(err) {
				t.Errorf("apply created %s: %v", f.wit.logDir, err)
			}
			f.wit.logDir = real
			if _, _, errs := f.apply(t); !strings.Contains(errs, "revoked in log") {
				t.Errorf("with the real log: %s", errs)
			}
		})
	}
}

const (
	fixtureOld = "crypto.createHash('md5')\n"
	fixtureNew = "crypto.createHash('sha256')\n"
)

type applyFixture struct {
	root, repo, patchFile, app, approvalID string
	wit                                    applyWitness
	trust                                  migrateTrustFixture
}

func newApplyFixture(t *testing.T) applyFixture {
	t.Helper()
	return newApplyFixtureWith(t, func(*applyWitness) {})
}

// newApplyFixtureAt is newApplyFixture with a witness clock that is off by skew
// when the log is cosigned after the consumption.
func newApplyFixtureAt(t *testing.T, skew time.Duration) applyFixture {
	t.Helper()
	return newApplyFixtureWith(t, func(w *applyWitness) { w.clock.Store(int64(skew)) })
}

func newApplyFixtureWith(t *testing.T, set func(*applyWitness)) applyFixture {
	t.Helper()
	root := t.TempDir()
	f := applyFixture{root: root, repo: filepath.Join(root, "repo"), patchFile: filepath.Join(root, "patch.diff")}
	if err := os.Mkdir(f.repo, 0o755); err != nil {
		t.Fatal(err)
	}
	patch := []byte("--- a/hash.js\n+++ b/hash.js\n@@ -1 +1 @@\n-" + fixtureOld + "+" + fixtureNew)
	for path, data := range map[string][]byte{filepath.Join(f.repo, "hash.js"): []byte(fixtureOld), f.patchFile: patch} {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.app = appDatabase(t, t.Context())
	f.wit = startApplyWitness(t, root)
	set(&f.wit)
	f.approvalID = storeConsumedPatchApproval(t, t.Context(), f.app, patch, f.repo, f.wit)
	loaded, ok := migrateTrustByApp.Load(f.app)
	if !ok {
		t.Fatal("no trust fixture")
	}
	f.trust = loaded.(migrateTrustFixture)
	return f
}

func (f applyFixture) apply(t *testing.T, more ...string) (int, string, string) {
	t.Helper()
	return runCLI(t, append([]string{"migrate", "apply", "--repo", f.repo, "--patch", f.patchFile,
		"--database-url", f.app, "--approval-id", f.approvalID,
		"--log", f.wit.logDir, "--keys", f.wit.keys, "--witness", f.wit.vkey, "--witness-url", f.wit.url}, more...)...)
}

func (f applyFixture) wantUnpatched(t *testing.T) {
	t.Helper()
	if got := string(mustRead(t, filepath.Join(f.repo, "hash.js"))); got != fixtureOld {
		t.Errorf("refused apply changed the tree: %q", got)
	}
}

// request returns the stored envelope of the consumed request.
func (f applyFixture) request(t *testing.T) []byte {
	t.Helper()
	var raw []byte
	f.withStore(t, func(ctx context.Context, st *store.Store) error {
		requestID, _, _, _, _, err := st.LoadApproval(ctx, f.approvalID)
		if err != nil {
			return err
		}
		raw, _, _, _, err = st.DecisionInputs(ctx, requestID)
		return err
	})
	return raw
}

func (f applyFixture) otherRequest(t *testing.T) []byte {
	t.Helper()
	st, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "low", Issued: "2026-12-01", Expires: "2027-02-28",
		Reason: "another patch", TrustDigest: f.trust.root,
		Requester: approval.Identity{ID: "req", Issuer: "https://idp.example/req", Subject: "sub-req"},
		Action:    &approval.Action{Type: "apply-patch", ParametersDigest: evidence.DigestOf([]byte("another patch")), Target: f.repo},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(f.trust.requester, st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// revokeInLog runs pqtrail revoke --log. The database does not hear of it.
func (f applyFixture) revokeInLog(t *testing.T, request []byte) {
	t.Helper()
	f.revokeInLogBy(t, f.trust.approverDir, request)
}

func (f applyFixture) revokeInLogBy(t *testing.T, keys string, request []byte) {
	t.Helper()
	if code, _, errs := f.revoke(t, keys, request, "--witness-url", f.wit.url, "--witness", f.wit.vkey); code != 0 {
		t.Fatalf("revoke: %s", errs)
	}
}

func (f applyFixture) revoke(t *testing.T, keys string, request []byte, more ...string) (int, string, string) {
	t.Helper()
	trustFile, requestFile := filepath.Join(f.root, "trust.json"), filepath.Join(f.root, "request.json")
	var trustRaw []byte
	f.withStore(t, func(ctx context.Context, st *store.Store) error {
		var err error
		_, trustRaw, _, err = st.CurrentTrust(ctx)
		return err
	})
	for path, data := range map[string][]byte{trustFile: trustRaw, requestFile: request} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return runCLI(t, append([]string{"revoke", "--log", f.wit.logDir, "--log-keys", f.wit.keys,
		"--trust", trustFile, "--trust-root", f.trust.root, "--keys", keys,
		"--request", requestFile, "--out", filepath.Join(f.root, "revocation.json")}, more...)...)
}

func (f applyFixture) withStore(t *testing.T, fn func(context.Context, *store.Store) error) {
	t.Helper()
	st, err := store.Open(t.Context(), f.app)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := fn(t.Context(), st); err != nil {
		t.Fatal(err)
	}
}

// changeLogEntry flips one byte of a logged entry and leaves the tree as is.
func changeLogEntry(t *testing.T, logDir string) {
	t.Helper()
	changed := false
	err := filepath.WalkDir(filepath.Join(logDir, "tile", "entries"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		raw[len(raw)-1] ^= 1
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
		changed = true
		return os.WriteFile(path, raw, 0o600)
	})
	if err != nil || !changed {
		t.Fatalf("log entry not changed: %v", err)
	}
}
