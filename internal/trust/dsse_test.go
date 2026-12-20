package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"testing"

	"pqtrail/internal/evidence"
)

func TestSignDSSERoundTrip(t *testing.T) {
	s := newSigner(t)
	payload := []byte(`{"hello":"in-toto"}`)
	env, err := s.SignDSSE(evidence.PayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	if env.PayloadType != evidence.PayloadType {
		t.Fatalf("payload type %q", env.PayloadType)
	}
	if len(env.Signatures) != 2 {
		t.Fatalf("signatures %d", len(env.Signatures))
	}
	if env.Signatures[0].KeyID != s.Ed25519KeyID() || env.Signatures[1].KeyID != s.MLDSAKeyID() {
		t.Fatalf("key ids %s %s", env.Signatures[0].KeyID, env.Signatures[1].KeyID)
	}
	msg := evidence.PAE(env.PayloadType, env.Payload)
	if !ed25519.Verify(s.Ed25519Public(), msg, env.Signatures[0].Sig) {
		t.Fatal("ed25519 verify")
	}
	if err := mldsa.Verify(s.MLDSAPublic(), msg, env.Signatures[1].Sig, &mldsa.Options{Context: evidence.MLDSAContext}); err != nil {
		t.Fatalf("mldsa verify: %v", err)
	}
	payload[0] ^= 0xff
	if bytes.Equal(env.Payload, payload) {
		t.Fatal("envelope aliases caller payload")
	}
	if _, err := s.SignDSSE("application/json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
}

func TestSignDSSERejects(t *testing.T) {
	s := newSigner(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 1<<20+1)
	big[0] = '{'
	cases := []struct {
		name    string
		signer  *Signer
		typ     string
		payload []byte
		want    error
	}{
		{name: "nil signer", signer: nil, typ: evidence.PayloadType, payload: []byte("{}"), want: ErrInvalidKey},
		{name: "zero signer", signer: &Signer{}, typ: evidence.PayloadType, payload: []byte("{}"), want: ErrInvalidKey},
		{name: "short ed25519", signer: &Signer{ed: priv[:10]}, typ: evidence.PayloadType, payload: []byte("{}"), want: ErrInvalidKey},
		{name: "missing mldsa", signer: &Signer{ed: priv}, typ: evidence.PayloadType, payload: []byte("{}"), want: ErrInvalidKey},
		{name: "empty payload", signer: s, typ: evidence.PayloadType, payload: nil, want: ErrMalformed},
		{name: "empty payload bytes", signer: s, typ: evidence.PayloadType, payload: []byte{}, want: ErrMalformed},
		{name: "too large", signer: s, typ: evidence.PayloadType, payload: big, want: ErrMalformed},
		{name: "empty type", signer: s, typ: "", payload: []byte("{}"), want: ErrMalformed},
		{name: "trust type", signer: s, typ: PayloadType, payload: []byte("{}"), want: ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.signer.SignDSSE(tc.typ, tc.payload)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	exact, err := s.SignDSSE(evidence.PayloadType, make([]byte, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if len(exact.Payload) != 1<<20 {
		t.Fatalf("len %d", len(exact.Payload))
	}
}
