package evidence

import (
	"errors"
	"strings"
	"testing"
)

func TestPAE(t *testing.T) {
	// Test vector from the DSSE protocol specification.
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Fatalf("empty PAE = %q", got)
	}
}

func testSigner(t *testing.T) (*Signer, *Verifier) {
	t.Helper()
	dir := t.TempDir()
	if err := GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := LoadVerifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

func testEnvelope(t *testing.T, s *Signer) *Envelope {
	t.Helper()
	st, err := NewCBOMStatement(DigestOf([]byte("cbom")), CBOMPredicate{Format: "CycloneDX", SpecVersion: "1.7"})
	return mustSign(t, s, st, err)
}

func cloneEnvelope(e *Envelope) *Envelope {
	c := &Envelope{PayloadType: e.PayloadType, Payload: append([]byte(nil), e.Payload...)}
	for _, s := range e.Signatures {
		c.Signatures = append(c.Signatures, Signature{KeyID: s.KeyID, Sig: append([]byte(nil), s.Sig...)})
	}
	return c
}

func TestSignVerifyRoundTrip(t *testing.T) {
	s, v := testSigner(t)
	env := testEnvelope(t, s)
	if env.PayloadType != PayloadType || len(env.Signatures) != 2 {
		t.Fatalf("unexpected envelope shape: %+v", env)
	}
	if env.Signatures[0].KeyID != v.Ed25519KeyID() || env.Signatures[1].KeyID != v.MLDSA65KeyID() {
		t.Fatal("unexpected key IDs")
	}
	st, err := VerifyEnvelope(v, env)
	if err != nil {
		t.Fatal(err)
	}
	if st.PredicateType != PredicateCBOM {
		t.Fatalf("predicateType %q", st.PredicateType)
	}
	// Canonical encoding round-trips through ParseEnvelope.
	b, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env2, err := ParseEnvelope(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := env2.Marshal()
	if string(b) != string(b2) {
		t.Fatal("envelope encoding not stable")
	}
	if _, err := VerifyEnvelope(v, env2); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyEnvelopeNegative(t *testing.T) {
	s, v := testSigner(t)
	_, otherV := testSigner(t)
	base := testEnvelope(t, s)

	cases := []struct {
		name   string
		mutate func(e *Envelope)
		v      *Verifier
		want   error
		substr string
	}{
		{"removed ed25519", func(e *Envelope) { e.Signatures = e.Signatures[1:] }, v, ErrMissingSignature, "Ed25519"},
		{"removed ml-dsa", func(e *Envelope) { e.Signatures = e.Signatures[:1] }, v, ErrMissingSignature, "ML-DSA-65"},
		{"no signatures", func(e *Envelope) { e.Signatures = nil }, v, ErrMissingSignature, ""},
		{"corrupted ml-dsa", func(e *Envelope) { e.Signatures[1].Sig[100] ^= 0x01 }, v, ErrBadSignature, "ML-DSA-65"},
		{"truncated ml-dsa", func(e *Envelope) { e.Signatures[1].Sig = e.Signatures[1].Sig[:100] }, v, ErrBadSignature, "ML-DSA-65"},
		{"corrupted ed25519", func(e *Envelope) { e.Signatures[0].Sig[3] ^= 0x80 }, v, ErrBadSignature, "Ed25519"},
		{"payload changed", func(e *Envelope) { e.Payload[len(e.Payload)-2] ^= 0x01 }, v, ErrBadSignature, ""},
		{"payload type changed", func(e *Envelope) { e.PayloadType = "application/json" }, v, ErrUnsupportedPayloadType, ""},
		{"duplicate ed25519", func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) }, v, ErrDuplicateSignature, ""},
		{"duplicate ml-dsa", func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[1]) }, v, ErrDuplicateSignature, ""},
		{"swapped sigs", func(e *Envelope) {
			e.Signatures[0].Sig, e.Signatures[1].Sig = e.Signatures[1].Sig, e.Signatures[0].Sig
		}, v, ErrBadSignature, ""},
		{"other keys", func(*Envelope) {}, otherV, ErrMissingSignature, ""},
		{"too many", func(e *Envelope) {
			for range 10 {
				e.Signatures = append(e.Signatures, Signature{KeyID: "x", Sig: []byte{1}})
			}
		}, v, ErrTooManySignatures, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := cloneEnvelope(base)
			c.mutate(e)
			_, err := VerifyEnvelope(c.v, e)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if c.substr != "" && !strings.Contains(err.Error(), c.substr) {
				t.Fatalf("error %q does not mention %q", err, c.substr)
			}
		})
	}
}

func TestVerifyEnvelopeIgnoresUnknownSignatures(t *testing.T) {
	s, v := testSigner(t)
	e := cloneEnvelope(testEnvelope(t, s))
	e.Signatures = append([]Signature{{KeyID: "rsa:deadbeef", Sig: []byte("junk")}}, e.Signatures...)
	if _, err := VerifyEnvelope(v, e); err != nil {
		t.Fatalf("unknown extra signature should be ignored: %v", err)
	}
	// An unknown signature never substitutes a required one.
	e.Signatures = e.Signatures[:2]
	if _, err := VerifyEnvelope(v, e); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("got %v, want ErrMissingSignature", err)
	}
}

func TestParseEnvelopeStrict(t *testing.T) {
	for _, in := range []string{
		``, `null`, `{}`, `[]`,
		`{"payloadType":"a","payload":"YQ==","signatures":[{"keyid":"k","sig":"YQ=="}],"extra":1}`,
		`{"payloadType":"a","payload":"YQ==","payload":"YQ==","signatures":[{"keyid":"k","sig":"YQ=="}]}`,
		`{"PayloadType":"a","payload":"YQ==","signatures":[{"keyid":"k","sig":"YQ=="}]}`,
		`{"payloadType":"a","payload":"!!","signatures":[{"keyid":"k","sig":"YQ=="}]}`,
		`{"payloadType":"a","payload":"YQ==","signatures":[]}`,
	} {
		if _, err := ParseEnvelope([]byte(in)); err == nil {
			t.Errorf("ParseEnvelope(%s) succeeded", in)
		}
	}
	if _, err := ParseEnvelope([]byte(`{"payloadType":"a","payload":"YQ==","signatures":[{"keyid":"k","sig":"YQ=="}]}`)); err != nil {
		t.Errorf("valid envelope rejected: %v", err)
	}
}
