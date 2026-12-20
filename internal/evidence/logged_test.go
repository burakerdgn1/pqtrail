package evidence_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/rescan"
)

func TestVerifyLoggedEnvelopeRejectsUnsignedAndUnlogged(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	keys := filepath.Join(root, "keys")
	if err := evidence.GenerateKeys(keys); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	log, err := evidence.OpenLog(ctx, filepath.Join(root, "log"), signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := log.Close(cctx); err != nil {
			t.Errorf("close log: %v", err)
		}
	})

	stmt, err := rescan.StatementBytes(sampleDiff())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.VerifyLoggedEnvelope(ctx, stmt, log.Dir(), signer.Verifier(), rescan.PredicateType); err == nil {
		t.Fatal("unsigned statement accepted")
	}

	env, err := evidence.SignPayload(signer, evidence.PayloadType, stmt)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.VerifyLoggedEnvelope(ctx, raw, log.Dir(), signer.Verifier(), rescan.PredicateType); err == nil {
		t.Fatal("signed envelope missing from the log accepted")
	}
	if _, err := log.AppendEnvelope(ctx, env); err != nil {
		t.Fatal(err)
	}
	got, err := evidence.VerifyLoggedEnvelope(ctx, raw, log.Dir(), signer.Verifier(), rescan.PredicateType)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(stmt) {
		t.Fatalf("payload %s", got)
	}

	other, err := evidence.NewStatement(evidence.PredicateCBOM, []evidence.Subject{{
		Name: "cbom", Digest: map[string]string{"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}}, map[string]string{"format": "CycloneDX"})
	if err != nil {
		t.Fatal(err)
	}
	otherEnv, err := evidence.Sign(signer, other)
	if err != nil {
		t.Fatal(err)
	}
	otherRaw, err := otherEnv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.AppendEnvelope(ctx, otherEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.VerifyLoggedEnvelope(ctx, otherRaw, log.Dir(), signer.Verifier(), rescan.PredicateType); err == nil {
		t.Fatal("wrong predicate accepted")
	}
}

func sampleDiff() *rescan.Result {
	d := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	return &rescan.Result{
		PreviousScanID:           "scan-a",
		NewScanID:                "scan-b",
		PreviousCBOMDigest:       d,
		NewCBOMDigest:            d,
		PreviousEvaluationDigest: d,
		NewEvaluationDigest:      d,
		New:                      []rescan.Finding{},
		Resolved:                 []rescan.Finding{},
		Unchanged:                []rescan.Finding{},
		Unverified:               []rescan.Finding{},
	}
}
