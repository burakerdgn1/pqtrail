package evidence

import (
	"context"
	"errors"
	"testing"
)

// A consumption with a use id makes the bundle v0.4, which older verifiers
// reject, and nothing else does. The version cannot be exchanged.
func TestBundleVersionOfUseID(t *testing.T) {
	for _, tc := range []struct {
		name, predicateType string
		predicate           map[string]string
		version, other      string
	}{
		{"use id", PredicateConsumption, map[string]string{"useID": "00112233445566778899aabbccddeeff"}, "pqtrail-bundle/v0.4", BundleVersionDecisions},
		{"old consumption", PredicateConsumption, map[string]string{"reason": "x"}, BundleVersionDecisions, BundleVersionUseID},
		{"use id of another statement", PredicateApproval, map[string]string{"useID": "x"}, BundleVersionDecisions, BundleVersionUseID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			approver, _ := testSigner(t)
			ctx := context.Background()
			st, err := NewStatement(tc.predicateType, []Subject{{Name: "request", Digest: map[string]string{"sha256": DigestOf([]byte("r"))[len("sha256:"):]}}}, tc.predicate)
			env := mustSign(t, approver, st, err)
			idx, err := e.log.AppendEnvelope(ctx, env)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := EnvelopeLeafHash(env)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := DecisionsDigest([][]byte{leaf})
			if err != nil {
				t.Fatal(err)
			}
			arts := map[string][]byte{
				EntryCBOM: randomArtifact(t, "cbom"), EntryEvaluation: randomArtifact(t, "result"), EntryReport: randomArtifact(t, "report"),
			}
			inputs := appendNamed(t, e, signChain(t, e.signer, arts, digest), entryOrder)
			raw, err := BuildDecisionBundle(ctx, e.log, inputs, arts, []DecisionInput{{Envelope: env, LogIndex: idx}}, [][]byte{[]byte("trust")})
			if err != nil {
				t.Fatal(err)
			}
			b, err := ParseBundle(raw)
			if err != nil || b.Version != tc.version {
				t.Fatalf("version %q, want %q: %v", b.Version, tc.version, err)
			}
			if v := mustVerify(t, e, raw); len(v.Decisions) != 1 || len(v.Trust) != 1 {
				t.Errorf("decisions %d, trust %d", len(v.Decisions), len(v.Trust))
			}
			b.Version = tc.other
			if raw, err = b.Marshal(); err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyBundle(ctx, raw, e.logDir, e.ver); !errors.Is(err, ErrMalformedBundle) {
				t.Errorf("as %s: %v, want %v", tc.other, err, ErrMalformedBundle)
			}
		})
	}
}
