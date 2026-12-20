package trust

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
)

func testRoster(t *testing.T, n int) ([]*Signer, []Approver) {
	t.Helper()
	sevs := []string{"critical", "high", "medium", "low", "info"}
	ss := make([]*Signer, n)
	ap := make([]Approver, n)
	for i := range n {
		ss[i] = newSigner(t)
		ap[i] = ss[i].Approver(
			"a"+string(rune('0'+i)),
			"https://idp.example/"+string(rune('0'+i)),
			"sub-"+string(rune('0'+i)),
			sevs[i],
		)
	}
	return ss, ap
}

func baseDoc(ap []Approver) Document {
	return Document{
		Log:         Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   append([]Approver(nil), ap...),
		Policy:      Policy{CriticalApprovers: 2, MaxDays: 90},
	}
}

func signAll(t *testing.T, payload []byte, ss []*Signer) []byte {
	t.Helper()
	cur := payload
	for _, s := range ss {
		var err error
		cur, err = Sign(cur, s)
		if err != nil {
			t.Fatal(err)
		}
	}
	return cur
}

func envelopeOf(t *testing.T, raw []byte) *evidence.Envelope {
	t.Helper()
	var env evidence.Envelope
	if err := json.Unmarshal(raw, &env, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return &env
}

func marshalEnv(t *testing.T, env *evidence.Envelope) []byte {
	t.Helper()
	b, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyChain(t *testing.T) {
	ss, ap := testRoster(t, 5)
	v1, err := Init(baseDoc(ap[:4]))
	if err != nil {
		t.Fatal(err)
	}
	env1 := signAll(t, v1, ss[:4])
	root := Digest(v1)
	if err := VerifyChain([][]byte{env1}, root); err != nil {
		t.Fatal(err)
	}

	env := envelopeOf(t, env1)
	if env.PayloadType != PayloadType || !bytes.Equal(env.Payload, v1) {
		t.Fatal("envelope payload")
	}
	var wire struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(env1, &wire); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(wire.Payload)
	if err != nil || !bytes.Equal(decoded, v1) {
		t.Fatal("payload is not standard base64")
	}
	ids := make([]string, len(env.Signatures))
	for i, s := range env.Signatures {
		ids[i] = s.KeyID
		if i > 0 && ids[i] <= ids[i-1] {
			t.Fatal("signatures are not sorted by key id")
		}
	}
	for _, s := range ss[:4] {
		if !containsStr(ids, s.Ed25519KeyID()) || !containsStr(ids, s.MLDSAKeyID()) {
			t.Fatal("version 1 is missing an approver signature")
		}
	}

	nextAp := append(append([]Approver(nil), ap[:4]...), ap[4])
	next := baseDoc(nextAp)
	next.Policy.MaxDays = 45
	v2, err := Update(v1, next)
	if err != nil {
		t.Fatal(err)
	}
	env2 := signAll(t, v2, []*Signer{ss[0], ss[1], ss[4]})
	if err := VerifyChain([][]byte{env1, env2}, root); err != nil {
		t.Fatal(err)
	}

	v3, err := Update(v2, next)
	if err != nil {
		t.Fatal(err)
	}
	env3one := signAll(t, v3, []*Signer{ss[0]})
	if err := VerifyChain([][]byte{env1, env2, env3one}, root); !errors.Is(err, ErrSingleSigner) {
		t.Fatalf("single previous signer: %v", err)
	}

	if _, err := Sign(env1, ss[0]); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("sign again: %v", err)
	}
	stranger := newSigner(t)
	signedUnknown, err := Sign(env1, stranger)
	if err != nil {
		t.Fatalf("sign with a non-approver: %v", err)
	}
	if err := VerifyChain([][]byte{signedUnknown}, root); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("unknown signer: %v", err)
	}

	t.Run("wrong root", func(t *testing.T) {
		bad := "sha256:" + strings.Repeat("0", 64)
		if bad == root {
			bad = "sha256:" + strings.Repeat("a", 64)
		}
		if err := VerifyChain([][]byte{env1}, bad); !errors.Is(err, ErrWrongRoot) {
			t.Fatalf("%v", err)
		}
		if err := VerifyChain([][]byte{env1}, "sha256:abcd"); !errors.Is(err, ErrWrongRoot) {
			t.Fatalf("short root: %v", err)
		}
	})
	t.Run("mutate payload", func(t *testing.T) {
		e := envelopeOf(t, env1)
		e.Payload = append([]byte(nil), e.Payload...)
		i := bytes.Index(e.Payload, []byte("pqtrail.example/log"))
		if i < 0 {
			t.Fatal("origin not in payload")
		}
		e.Payload[i+len("pqtrail.example/log")-1] ^= 1
		if err := VerifyChain([][]byte{marshalEnv(t, e)}, root); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("drop signature", func(t *testing.T) {
		e := envelopeOf(t, env1)
		e.Signatures = append([]evidence.Signature(nil), e.Signatures[:len(e.Signatures)-1]...)
		if err := VerifyChain([][]byte{marshalEnv(t, e)}, root); !errors.Is(err, ErrMissingPossession) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("one algorithm", func(t *testing.T) {
		e := envelopeOf(t, env1)
		var keep []evidence.Signature
		for _, s := range e.Signatures {
			if s.KeyID != ss[3].MLDSAKeyID() {
				keep = append(keep, s)
			}
		}
		e.Signatures = keep
		if err := VerifyChain([][]byte{marshalEnv(t, e)}, root); !errors.Is(err, ErrMissingPossession) {
			t.Fatalf("v1 one algorithm: %v", err)
		}
		// Three previous approvers plus the new key. Dropping one algorithm
		// of the third previous approver leaves two full previous signers.
		full := signAll(t, v2, []*Signer{ss[0], ss[1], ss[2], ss[4]})
		e = envelopeOf(t, full)
		keep = nil
		for _, s := range e.Signatures {
			if s.KeyID != ss[2].Ed25519KeyID() {
				keep = append(keep, s)
			}
		}
		e.Signatures = keep
		if err := VerifyChain([][]byte{env1, marshalEnv(t, e)}, root); err != nil {
			t.Fatal(err)
		}
		// The same update with only one full previous signer does not count
		// a single algorithm as a signature.
		partial := signAll(t, v2, []*Signer{ss[0], ss[1], ss[4]})
		e = envelopeOf(t, partial)
		keep = nil
		for _, s := range e.Signatures {
			if s.KeyID != ss[1].MLDSAKeyID() {
				keep = append(keep, s)
			}
		}
		e.Signatures = keep
		if err := VerifyChain([][]byte{env1, marshalEnv(t, e)}, root); !errors.Is(err, ErrSingleSigner) {
			t.Fatalf("partial previous signer: %v", err)
		}
	})
	t.Run("missing possession", func(t *testing.T) {
		env := signAll(t, v1, ss[:3])
		if err := VerifyChain([][]byte{env}, root); !errors.Is(err, ErrMissingPossession) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("missing new signature", func(t *testing.T) {
		env := signAll(t, v2, []*Signer{ss[0], ss[1]})
		if err := VerifyChain([][]byte{env1, env}, root); !errors.Is(err, ErrMissingSignature) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("single previous plus new", func(t *testing.T) {
		env := signAll(t, v2, []*Signer{ss[0], ss[4]})
		if err := VerifyChain([][]byte{env1, env}, root); !errors.Is(err, ErrSingleSigner) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("bad signature", func(t *testing.T) {
		e := envelopeOf(t, env1)
		e.Signatures[0].Sig = append([]byte(nil), e.Signatures[0].Sig...)
		e.Signatures[0].Sig[0] ^= 1
		if err := VerifyChain([][]byte{marshalEnv(t, e)}, root); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("duplicate signature key", func(t *testing.T) {
		e := envelopeOf(t, env1)
		e.Signatures = append(e.Signatures, e.Signatures[0])
		if err := VerifyChain([][]byte{marshalEnv(t, e)}, root); !errors.Is(err, ErrDuplicateKey) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("skipped version", func(t *testing.T) {
		if err := VerifyChain([][]byte{env2, env1}, root); !errors.Is(err, ErrSkippedVersion) {
			t.Fatalf("reordered: %v", err)
		}
		env3 := signAll(t, v3, []*Signer{ss[0], ss[1]})
		if err := VerifyChain([][]byte{env1, env3}, root); !errors.Is(err, ErrSkippedVersion) {
			t.Fatalf("gap: %v", err)
		}
	})
	t.Run("forked version", func(t *testing.T) {
		other := baseDoc(ap[:4])
		other.Policy.MaxDays = 30
		raw, err := Init(other)
		if err != nil {
			t.Fatal(err)
		}
		envOther := signAll(t, raw, ss[:4])
		if err := VerifyChain([][]byte{env1, envOther}, root); !errors.Is(err, ErrForkedVersion) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("removed approver still signs", func(t *testing.T) {
		kept := append(append([]Approver(nil), ap[:3]...), ap[4])
		doc := baseDoc(kept)
		raw, err := Update(v1, doc)
		if err != nil {
			t.Fatal(err)
		}
		// ss[3] is not on this version. ss[0] and ss[3] are previous identities.
		env := signAll(t, raw, []*Signer{ss[0], ss[3], ss[4]})
		if err := VerifyChain([][]byte{env1, env}, root); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("key on neither version", func(t *testing.T) {
		env := signAll(t, v2, []*Signer{ss[0], ss[1], ss[4], stranger})
		if err := VerifyChain([][]byte{env1, env}, root); !errors.Is(err, ErrUnknownSigner) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("previous digest mismatch", func(t *testing.T) {
		doc := baseDoc(nextAp)
		doc.Version = 2
		doc.PreviousDigest = "sha256:" + strings.Repeat("11", 32)
		raw, err := Marshal(&doc)
		if err != nil {
			t.Fatal(err)
		}
		env := signAll(t, raw, []*Signer{ss[0], ss[1], ss[4]})
		if err := VerifyChain([][]byte{env1, env}, root); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("malformed envelope", func(t *testing.T) {
		if err := VerifyChain(nil, root); !errors.Is(err, ErrMalformed) {
			t.Fatalf("empty: %v", err)
		}
		if err := VerifyChain([][]byte{[]byte(`{"payloadType":"nope"}`)}, root); !errors.Is(err, ErrMalformed) {
			t.Fatalf("payload type: %v", err)
		}
		if err := VerifyChain([][]byte{[]byte("{")}, root); !errors.Is(err, ErrMalformed) {
			t.Fatalf("truncated: %v", err)
		}
	})
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
