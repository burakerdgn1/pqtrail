package evidence

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func signChain(t *testing.T, s *Signer, artifacts map[string][]byte, decisionsDigest string) map[string]*Envelope {
	t.Helper()
	cbomD := DigestOf(artifacts[EntryCBOM])
	resD := DigestOf(artifacts[EntryEvaluation])
	repD := DigestOf(artifacts[EntryReport])
	envs := map[string]*Envelope{}
	st, err := NewCBOMStatement(cbomD, CBOMPredicate{Format: "CycloneDX", SpecVersion: "1.7", Scanner: Tool{Name: "pqtrail-scanner-jsts", Version: "0.1.0"}})
	envs[EntryCBOM] = mustSign(t, s, st, err)
	st, err = NewEvaluationStatement(resD, cbomD, EvaluationPredicate{
		Engine: "opa", EngineVersion: "1.23.2", EvaluationDate: "2026-12-18",
		Evaluations: []PolicyEvaluation{{Policy: "tr-02102-1", PolicyVersion: "2026-01", PolicyDigest: DigestOf([]byte("policy")), ResultDigest: DigestOf([]byte("r1"))}},
	})
	envs[EntryEvaluation] = mustSign(t, s, st, err)
	st, err = NewReportStatement(repD, resD, ReportPredicate{
		Generator: Tool{Name: "pqtrail", Version: "0.1.0"}, Format: "markdown", DecisionsDigest: decisionsDigest,
	})
	envs[EntryReport] = mustSign(t, s, st, err)
	return envs
}

func newSignedDecision(t *testing.T, s *Signer, predType string) *Envelope {
	t.Helper()
	d := strings.TrimPrefix(DigestOf([]byte(predType)), "sha256:")
	st, err := NewStatement(predType, []Subject{{
		Name:   "request",
		Digest: map[string]string{"sha256": d},
	}}, map[string]string{"reason": predType})
	return mustSign(t, s, st, err)
}

func appendNamed(t *testing.T, e *testEnv, envs map[string]*Envelope, names []string) []BundleInput {
	t.Helper()
	ctx := context.Background()
	var inputs []BundleInput
	for _, name := range names {
		idx, err := e.log.AppendEnvelope(ctx, envs[name])
		if err != nil {
			t.Fatalf("AppendEnvelope(%s): %v", name, err)
		}
		inputs = append(inputs, BundleInput{Name: name, Envelope: envs[name], LogIndex: idx})
	}
	return inputs
}

type builtDecision struct {
	bundle    []byte
	digest    string
	report    []byte
	arts      map[string][]byte
	inputs    []BundleInput
	decisions []DecisionInput
}

func buildDecisions(t *testing.T, e *testEnv, approver *Signer, predTypes []string, digestFor func(leaves [][]byte) string) builtDecision {
	t.Helper()
	ctx := context.Background()
	var decisions []DecisionInput
	var leaves [][]byte
	for _, pt := range predTypes {
		env := newSignedDecision(t, approver, pt)
		if env.Signatures[0].KeyID == e.ver.Ed25519KeyID() {
			t.Fatal("decision signed by the log key")
		}
		raw, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		idx, err := e.log.AppendEnvelope(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		decisions = append(decisions, DecisionInput{Envelope: env, LogIndex: idx})
		leaves = append(leaves, leafHash(raw))
	}
	digest := digestFor(leaves)
	arts := map[string][]byte{
		EntryCBOM:       randomArtifact(t, "cbom"),
		EntryEvaluation: randomArtifact(t, "result"),
		EntryReport:     randomArtifact(t, "report"),
	}
	envs := signChain(t, e.signer, arts, digest)
	report, err := envs[EntryReport].Marshal()
	if err != nil {
		t.Fatal(err)
	}
	inputs := appendNamed(t, e, envs, entryOrder)
	trust := []byte("trust-envelope-bytes")
	bundle, err := BuildDecisionBundle(ctx, e.log, inputs, arts, decisions, [][]byte{trust})
	if err != nil {
		t.Fatalf("BuildDecisionBundle: %v", err)
	}
	return builtDecision{bundle: bundle, digest: digest, report: report, arts: arts, inputs: inputs, decisions: decisions}
}

func realDigest(t *testing.T) func([][]byte) string {
	t.Helper()
	return func(leaves [][]byte) string {
		t.Helper()
		d, err := DecisionsDigest(leaves)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
}

func TestDecisionBundle(t *testing.T) {
	e := newTestEnv(t)
	if e.ver.AllowsLegacy() {
		t.Fatal("verifier allows legacy")
	}
	approver, _ := testSigner(t)
	if approver.Verifier().Ed25519KeyID() == e.ver.Ed25519KeyID() {
		t.Fatal("approver key equals log key")
	}
	ctx := context.Background()
	types := []string{PredicateApprovalRequest, PredicateApproval, PredicateConsumption, PredicateRevocation}
	built := buildDecisions(t, e, approver, types, realDigest(t))

	parsed, err := ParseBundle(built.bundle)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if parsed.Version != BundleVersionDecisions {
		t.Fatalf("version %s", parsed.Version)
	}
	again, err := parsed.Marshal()
	if err != nil || !bytes.Equal(again, built.bundle) {
		t.Fatal("v0.3 bundle did not round-trip")
	}
	if len(parsed.Trust) != 1 || !bytes.Equal(parsed.Trust[0], []byte("trust-envelope-bytes")) {
		t.Fatalf("trust = %q", parsed.Trust)
	}
	gotReport, err := parsed.Entries[2].Envelope.Marshal()
	if err != nil || !bytes.Equal(gotReport, built.report) {
		t.Fatal("report envelope was modified")
	}
	if _, err := VerifyEnvelope(e.ver, built.decisions[0].Envelope); err == nil {
		t.Fatal("log key verified an approver envelope")
	}

	v := mustVerify(t, e, built.bundle)
	if v.Legacy || e.ver.AllowsLegacy() {
		t.Fatal("v0.3 treated as legacy")
	}
	if _, err := VerifyBundle(ctx, built.bundle, e.logDir, e.ver.AllowLegacy()); err != nil {
		t.Fatalf("AllowLegacy rejected v0.3: %v", err)
	}
	if len(v.Entries) != 7 || v.Entries[0].Name != EntryCBOM || v.Entries[2].Name != EntryReport {
		t.Fatalf("entries %+v", namesOf(v.Entries))
	}
	if len(v.Decisions) != 4 || len(v.Statements) != 3 {
		t.Fatalf("decisions %d statements %d", len(v.Decisions), len(v.Statements))
	}
	if _, ok := v.Statements["decision-0"]; ok {
		t.Fatal("decision statement stored in Statements")
	}
	for i, pt := range types {
		want := fmt.Sprintf("decision-%d", i)
		if v.Entries[3+i].Name != want || v.Decisions[i].Name != want || v.Decisions[i].Statement.PredicateType != pt {
			t.Fatalf("decision %d: %+v", i, v.Decisions[i])
		}
	}
	if v.DecisionsDigest != built.digest {
		t.Fatalf("digest %s, want %s", v.DecisionsDigest, built.digest)
	}
	if len(v.Trust) != 1 || !bytes.Equal(v.Trust[0], []byte("trust-envelope-bytes")) {
		t.Fatalf("verified trust %q", v.Trust)
	}
	if v.Checkpoint.Size != 7 || v.LogCheckpoint.Size != 7 {
		t.Fatalf("checkpoint sizes %d %d", v.Checkpoint.Size, v.LogCheckpoint.Size)
	}

	_, err = BuildDecisionBundle(ctx, nil, built.inputs, built.arts, built.decisions, [][]byte{[]byte("t")})
	if !errors.Is(err, errNilLog) {
		t.Fatalf("nil log: %v", err)
	}
	_, err = BuildDecisionBundle(ctx, e.log, built.inputs, built.arts, []DecisionInput{{
		Envelope: built.decisions[0].Envelope,
		LogIndex: built.inputs[0].LogIndex,
	}}, [][]byte{[]byte("trust-envelope-bytes")})
	wantErr(t, err, ErrLogEntryMismatch, "decision-0")

	t.Run("leaf hash", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Entries[3].LeafHash[0] ^= 1 })
		_, err := VerifyBundle(ctx, mut, e.logDir, e.ver)
		wantErr(t, err, ErrLeafHashMismatch, "decision-0")
	})
	t.Run("name gap", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Entries[3].Name = "decision-1" })
		_, err := ParseBundle(mut)
		wantErr(t, err, ErrMalformedBundle, `want "decision-0"`)
	})
	t.Run("no trust", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Trust = nil })
		_, err := ParseBundle(mut)
		wantErr(t, err, ErrMalformedBundle, "trust")
	})
	t.Run("bad predicate", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) {
			st, err := NewStatement(PredicateReport, []Subject{{
				Name:   "request",
				Digest: map[string]string{"sha256": strings.Repeat("ab", 32)},
			}}, map[string]string{"reason": "no"})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := st.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			b.Entries[3].Envelope.Payload = raw
		})
		_, err := VerifyBundle(ctx, mut, e.logDir, e.ver)
		wantErr(t, err, ErrUnexpectedPredicateType, PredicateReport)
	})
	t.Run("bad payload type", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Entries[3].Envelope.PayloadType = "text/plain" })
		_, err := VerifyBundle(ctx, mut, e.logDir, e.ver)
		wantErr(t, err, ErrUnsupportedPayloadType, "text/plain")
	})
	t.Run("shared log index", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Entries[3].LogIndex = b.Entries[0].LogIndex })
		_, err := ParseBundle(mut)
		wantErr(t, err, ErrMalformedBundle, "share log index")
	})
	t.Run("decision artifact", func(t *testing.T) {
		mut := rewriteBundle(t, built.bundle, func(b *Bundle) {
			delete(b.Artifacts, EntryReport)
			b.Artifacts["decision-0"] = []byte("x")
		})
		_, err := ParseBundle(mut)
		wantErr(t, err, ErrMalformedBundle, "decision-0")
	})
	t.Run("too many decisions", func(t *testing.T) {
		ok := rewriteBundle(t, built.bundle, func(b *Bundle) { cloneDecisions(b, maxDecisionEntries) })
		if _, err := ParseBundle(ok); err != nil {
			t.Fatalf("max decisions rejected: %v", err)
		}
		over := rewriteBundle(t, built.bundle, func(b *Bundle) { cloneDecisions(b, maxDecisionEntries+1) })
		_, err := ParseBundle(over)
		wantErr(t, err, ErrMalformedBundle, "entries")
	})
	t.Run("trust limits", func(t *testing.T) {
		empty := rewriteBundle(t, built.bundle, func(b *Bundle) { b.Trust = [][]byte{[]byte("ok"), {}} })
		_, err := ParseBundle(empty)
		wantErr(t, err, ErrMalformedBundle, "trust envelope 1")
		tooMany := rewriteBundle(t, built.bundle, func(b *Bundle) {
			b.Trust = make([][]byte, maxTrustEnvelopes+1)
			for i := range b.Trust {
				b.Trust[i] = []byte("x")
			}
		})
		_, err = ParseBundle(tooMany)
		wantErr(t, err, ErrMalformedBundle, "trust envelopes")
		over := rewriteBundle(t, built.bundle, func(b *Bundle) {
			b.Trust = [][]byte{bytes.Repeat([]byte{1}, maxTrustEnvelopeBytes+1)}
		})
		_, err = ParseBundle(over)
		wantErr(t, err, ErrMalformedBundle, "trust envelope 0")
		atCap := rewriteBundle(t, built.bundle, func(b *Bundle) {
			b.Trust = [][]byte{bytes.Repeat([]byte{1}, maxTrustEnvelopeBytes)}
		})
		if _, err := ParseBundle(atCap); err != nil {
			t.Fatalf("trust at cap rejected: %v", err)
		}
	})
}

func cloneDecisions(b *Bundle, n int) {
	fixed := append([]BundleEntry{}, b.Entries[:len(entryOrder)]...)
	dec := b.Entries[len(entryOrder)]
	b.Entries = fixed
	for i := 0; i < n; i++ {
		e := dec
		e.Name = fmt.Sprintf("decision-%d", i)
		e.LogIndex = uint64(100000 + i)
		b.Entries = append(b.Entries, e)
	}
}

func namesOf(entries []VerifiedEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name
	}
	return out
}

func TestBuildDecisionBundleRejectsEmpty(t *testing.T) {
	ctx := context.Background()
	_, err := BuildDecisionBundle(ctx, nil, nil, nil, nil, [][]byte{[]byte("t")})
	wantErr(t, err, ErrMalformedBundle, "no decision")
	_, err = BuildDecisionBundle(ctx, nil, nil, nil, []DecisionInput{{Envelope: &Envelope{}}}, nil)
	wantErr(t, err, ErrMalformedBundle, "no trust")
	_, err = BuildDecisionBundle(ctx, nil, nil, nil, []DecisionInput{{Envelope: &Envelope{}}}, [][]byte{})
	wantErr(t, err, ErrMalformedBundle, "no trust")
	_, err = BuildDecisionBundle(ctx, nil, nil, nil, []DecisionInput{{}}, [][]byte{[]byte("t")})
	wantErr(t, err, ErrMalformedBundle, "no envelope")
}

func TestDecisionBundleDigestMismatch(t *testing.T) {
	e := newTestEnv(t)
	approver, _ := testSigner(t)
	ctx := context.Background()
	wrong := func([][]byte) string {
		d, err := DecisionsDigest([][]byte{bytes.Repeat([]byte{9}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	bundle := buildDecisions(t, e, approver, []string{PredicateApprovalRequest}, wrong).bundle
	_, err := VerifyBundle(ctx, bundle, e.logDir, e.ver)
	wantErr(t, err, ErrSubjectChain, "decisions digest")

	empty := buildDecisions(t, e, approver, []string{PredicateApproval}, func([][]byte) string { return "" }).bundle
	_, err = VerifyBundle(ctx, empty, e.logDir, e.ver)
	wantErr(t, err, ErrSubjectChain, "decisions digest")
}

func TestBundleV02RejectsDecisionShape(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	if bytes.Contains(r.bundle, []byte(`"trust"`)) || bytes.Contains(r.bundle, []byte("decisionsDigest")) {
		t.Fatal("v0.2 bundle contains trust or decisionsDigest")
	}
	v := mustVerify(t, e, r.bundle)
	if v.DecisionsDigest != "" || len(v.Decisions) != 0 || v.Trust != nil || len(v.Entries) != 3 {
		t.Fatal("v0.2 verification gained decision fields")
	}
	var rp ReportPredicate
	if err := v.Statements[EntryReport].DecodePredicate(&rp); err != nil {
		t.Fatal(err)
	}
	if rp.DecisionsDigest != "" {
		t.Fatal(rp.DecisionsDigest)
	}

	fourth := rewriteBundle(t, r.bundle, func(b *Bundle) {
		extra := b.Entries[2]
		extra.Name = "decision-0"
		extra.LogIndex = 99
		b.Entries = append(b.Entries, extra)
	})
	_, err := ParseBundle(fourth)
	wantErr(t, err, ErrMalformedBundle, "got 4")

	withTrust := rewriteBundle(t, r.bundle, func(b *Bundle) {
		b.Trust = [][]byte{[]byte("trust-envelope-bytes")}
	})
	_, err = ParseBundle(withTrust)
	wantErr(t, err, ErrMalformedBundle, "trust")

	presentEmpty := bytes.Replace(r.bundle, []byte(`"version"`), []byte(`"trust":[],"version"`), 1)
	_, err = ParseBundle(presentEmpty)
	wantErr(t, err, ErrMalformedBundle, "trust")

	ctx := context.Background()
	digest, err := DecisionsDigest([][]byte{bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	arts := map[string][]byte{
		EntryCBOM:       randomArtifact(t, "cbom"),
		EntryEvaluation: randomArtifact(t, "result"),
		EntryReport:     randomArtifact(t, "report"),
	}
	envs := signChain(t, e.signer, arts, digest)
	inputs := appendNamed(t, e, envs, entryOrder)
	bundle, err := BuildBundle(ctx, e.log, inputs, arts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBundle(bundle); err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, bundle, e.logDir, e.ver)
	wantErr(t, err, ErrSubjectChain, "decisionsDigest")
}

func TestDecisionsDigest(t *testing.T) {
	h1 := bytes.Repeat([]byte{0xab}, 32)
	h2 := bytes.Repeat([]byte{0x01}, 32)
	a, err := DecisionsDigest([][]byte{h1, h2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecisionsDigest([][]byte{bytes.Clone(h1), bytes.Clone(h2)})
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("unstable digest %s vs %s", a, b)
	}
	body := `["` + hex.EncodeToString(h1) + `","` + hex.EncodeToString(h2) + `"]`
	if a != DigestOf([]byte(body)) {
		t.Fatalf("got %s, want digest of %s", a, body)
	}
	c, err := DecisionsDigest([][]byte{h2})
	if err != nil {
		t.Fatal(err)
	}
	if c == a {
		t.Fatal("different hash produced the same digest")
	}
	empty, err := DecisionsDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty != DigestOf([]byte("[]")) {
		t.Fatalf("empty digest %s", empty)
	}
	empty2, err := DecisionsDigest([][]byte{})
	if err != nil || empty2 != empty {
		t.Fatalf("nil and empty differ: %s %s %v", empty, empty2, err)
	}
	if _, err := DecisionsDigest([][]byte{h1[:31]}); err == nil {
		t.Fatal("short hash accepted")
	}
	if _, err := DecisionsDigest([][]byte{nil}); err == nil {
		t.Fatal("nil hash accepted")
	}

	st, err := NewReportStatement(DigestOf([]byte("r")), DigestOf([]byte("e")), ReportPredicate{Format: "markdown"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("decisionsDigest")) {
		t.Fatalf("empty decisionsDigest encoded: %s", raw)
	}
	st2, err := NewReportStatement(DigestOf([]byte("r")), DigestOf([]byte("e")), ReportPredicate{Format: "markdown", DecisionsDigest: a})
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := st2.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw2, []byte(`"decisionsDigest":"`+a+`"`)) {
		t.Fatalf("decisionsDigest missing: %s", raw2)
	}
}
