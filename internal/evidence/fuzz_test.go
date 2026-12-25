package evidence

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

func fuzzKeys(f *testing.F) (*Signer, *Verifier) {
	f.Helper()
	dir := f.TempDir()
	if err := GenerateKeys(dir); err != nil {
		f.Fatal(err)
	}
	s, err := LoadSigner(dir)
	if err != nil {
		f.Fatal(err)
	}
	return s, s.Verifier()
}

func seedEnvelope(f *testing.F, s *Signer) *Envelope {
	f.Helper()
	st, err := NewCBOMStatement(DigestOf([]byte("x")), CBOMPredicate{Format: "CycloneDX", SpecVersion: "1.7"})
	if err != nil {
		f.Fatal(err)
	}
	env, err := Sign(s, st)
	if err != nil {
		f.Fatal(err)
	}
	return env
}

func FuzzParseStatement(f *testing.F) {
	st, err := NewEvaluationStatement(DigestOf([]byte("r")), DigestOf([]byte("c")), EvaluationPredicate{Engine: "opa"})
	if err != nil {
		f.Fatal(err)
	}
	b, _ := st.Marshal()
	f.Add(b)
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"","predicate":{}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := ParseStatement(data)
		if err != nil {
			return
		}
		out, err := st.Marshal()
		if err != nil {
			t.Fatalf("parsed statement does not re-marshal: %v", err)
		}
		if _, err := ParseStatement(out); err != nil {
			t.Fatalf("re-marshaled statement does not parse: %v", err)
		}
	})
}

func FuzzParseEnvelope(f *testing.F) {
	s, v := fuzzKeys(f)
	env := seedEnvelope(f, s)
	b, _ := env.Marshal()
	f.Add(b)
	f.Add([]byte(`{"payloadType":"a","payload":"YQ==","signatures":[{"keyid":"k","sig":"YQ=="}]}`))
	f.Add([]byte(`{"payloadType":"","payload":"","signatures":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := ParseEnvelope(data)
		if err != nil {
			return
		}
		if _, err := e.Marshal(); err != nil {
			t.Fatalf("parsed envelope does not marshal: %v", err)
		}
		_, _ = VerifyEnvelope(v, e) // must not panic
	})
}

func FuzzParseCheckpoint(f *testing.F) {
	skey, vkey, err := note.GenerateKey(rand.Reader, DefaultOrigin)
	if err != nil {
		f.Fatal(err)
	}
	ns, _ := note.NewSigner(skey)
	nv, _ := note.NewVerifier(vkey)
	for _, text := range []string{
		DefaultOrigin + "\n3\n" + strings.Repeat("A", 43) + "=\n",
		DefaultOrigin + "\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
		DefaultOrigin + "\n01\nAA==\nextra\n",
	} {
		signed, err := note.Sign(&note.Note{Text: text}, ns)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(signed)
	}
	f.Add([]byte("x\n\n— x AAAA\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cp, err := parseCheckpoint(data, checkpointPolicy{log: nv})
		if err != nil {
			return
		}
		if len(cp.Root) != 32 || cp.Origin != DefaultOrigin {
			t.Fatalf("invalid checkpoint accepted: %+v", cp)
		}
		if _, _, err := checkpointUnverified(data); err != nil {
			t.Fatalf("verified checkpoint fails unverified parse: %v", err)
		}
	})
}

func FuzzParseBundle(f *testing.F) {
	s, _ := fuzzKeys(f)
	env := seedEnvelope(f, s)
	h := bytes.Repeat([]byte{1}, 32)
	b := Bundle{
		Version:    BundleVersion,
		Checkpoint: DefaultOrigin + "\n3\nAAAA\n\n— x AAAA\n",
		Artifacts:  map[string][]byte{EntryCBOM: []byte("{}")},
	}
	for i, name := range entryOrder {
		b.Entries = append(b.Entries, BundleEntry{Name: name, Envelope: *env, LogIndex: uint64(i), InclusionProof: [][]byte{h}, LeafHash: h})
	}
	raw, err := b.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	if _, err := ParseBundle(raw); err != nil {
		f.Fatalf("seed bundle does not parse: %v", err)
	}
	f.Add(raw)
	b.Version, b.Trust = BundleVersionDecisions, [][]byte{[]byte("trust")}
	b.Entries = append(b.Entries, BundleEntry{Name: "decision-0", Envelope: *env, LogIndex: 3, InclusionProof: [][]byte{h}, LeafHash: h})
	b.EntryCheckpoints = []EntryCheckpoint{{Name: "decision-0", Checkpoint: b.Checkpoint, InclusionProof: [][]byte{h}}}
	if raw, err = b.Marshal(); err != nil {
		f.Fatal(err)
	}
	if _, err := ParseBundle(raw); err != nil {
		f.Fatalf("seed bundle with an entry checkpoint does not parse: %v", err)
	}
	f.Add(raw)
	f.Add([]byte(`{"version":"pqtrail-bundle/v0.1","entries":[],"checkpoint":""}` + "\n"))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := ParseBundle(data)
		if err != nil {
			return
		}
		out, err := b.Marshal()
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("accepted bundle is not canonical: %v", err)
		}
	})
}
