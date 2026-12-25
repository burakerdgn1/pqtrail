package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
)

// A revocation that reached the log but not the database yet is pending. It
// must stop the apply just like a committed one, before any file is written.
func TestMigrateApplyRefusesRevokedRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		want    string
	}{
		{"pending", true, "revocation pending"},
		{"committed", false, "approval revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			root := t.TempDir()
			repo := filepath.Join(root, "repo")
			if err := os.Mkdir(repo, 0o755); err != nil {
				t.Fatal(err)
			}
			const old = "crypto.createHash('md5')\n"
			src := filepath.Join(repo, "hash.js")
			if err := os.WriteFile(src, []byte(old), 0o644); err != nil {
				t.Fatal(err)
			}
			patch := []byte("--- a/hash.js\n+++ b/hash.js\n@@ -1 +1 @@\n-crypto.createHash('md5')\n+crypto.createHash('sha256')\n")
			patchFile := filepath.Join(root, "patch.diff")
			if err := os.WriteFile(patchFile, patch, 0o644); err != nil {
				t.Fatal(err)
			}
			app := appDatabase(t, ctx)
			wit := startApplyWitness(t, root)
			approvalID := storeConsumedPatchApproval(t, ctx, app, patch, repo, wit)
			revokePatch(t, ctx, app, approvalID, tc.pending)

			code, out, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", patchFile,
				"--database-url", app, "--approval-id", approvalID,
				"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url)
			if code != 1 || !strings.Contains(errs, tc.want) {
				t.Errorf("exit %d, want 1 with %q\n%s\n%s", code, tc.want, errs, out)
			}
			got, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != old {
				t.Errorf("refused apply changed the tree: %q", got)
			}
		})
	}
}

// revokePatch stores a revocation by the approver. With pending set, the log
// append fails after the pending row is committed, as in a crash.
func revokePatch(t *testing.T, ctx context.Context, app, approvalID string, pending bool) {
	t.Helper()
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	loaded, ok := migrateTrustByApp.Load(app)
	if !ok {
		t.Fatal("no trust fixture")
	}
	fix := loaded.(migrateTrustFixture)
	requestID, _, _, _, ok, err := st.LoadApproval(ctx, approvalID)
	if err != nil || !ok {
		t.Fatalf("approval: %v %v", ok, err)
	}
	raw, _, _, ok, err := st.DecisionInputs(ctx, requestID)
	if err != nil || !ok {
		t.Fatalf("request: %v %v", ok, err)
	}
	req, err := evidence.ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: evidence.DigestOf(req.Payload), TrustDigest: fix.root,
		Approver: approval.Identity{ID: "apr", Issuer: "https://idp.example/apr", Subject: "sub-apr"},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(fix.approver, stmt)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	crash := errors.New("crash after the log append")
	err = st.PutRevocation(ctx, approvalID, signed, func(context.Context) (uint64, error) {
		if pending {
			return 0, crash
		}
		*fix.nextIndex++
		return *fix.nextIndex, nil
	})
	if pending != errors.Is(err, crash) || !pending && err != nil {
		t.Fatalf("revocation: %v", err)
	}
}
