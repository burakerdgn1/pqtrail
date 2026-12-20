package verify

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	json "encoding/json/v2"
)

func TestPackageRejectsMalformedAndUnknownVersion(t *testing.T) {
	for _, raw := range []string{"", "{", "null\n", "{\"version\":\n"} {
		if _, err := ParsePackage([]byte(raw)); !errors.Is(err, ErrMalformedBundle) && !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%q: %v", raw, err)
		}
	}
	unknown := []byte("{\"version\":\"pqtrail-package/v9\",\"bundle\":\"x\",\"checkpoint\":\"y\",\"tiles\":[],\"trust\":[],\"decisions\":[]}\n")
	_, err := ParsePackage(unknown)
	if !errors.Is(err, ErrMalformedBundle) || !strings.Contains(err.Error(), "pqtrail-package/v9") {
		t.Fatalf("unknown version: %v", err)
	}
	out := VerifyJSON([]byte(`{"package":"{}","ed25519":"","mldsa65":"","checkpoint":"","witnesses":[],"trustRoot":"","allowLegacy":false}`))
	if !strings.Contains(string(out), ErrMalformedBundle.Error()) || !strings.Contains(string(out), `"ok":false`) {
		t.Fatalf("malformed result: %s", out)
	}
	pemIn := []byte(`{"package":"","ed25519":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA","mldsa65":"","checkpoint":"","witnesses":[],"trustRoot":"","allowLegacy":false,"trustedPEM":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA"}`)
	out = VerifyJSON(pemIn)
	if !strings.Contains(string(out), `"ok":false`) {
		t.Fatalf("extra PEM field accepted: %s", out)
	}
}

func TestParsePackageRejectsDriveLetterTile(t *testing.T) {
	for _, path := range []string{
		`C:/Windows/win.ini`,
		`D:tile`,
		`tile:note`,
		`../etc/passwd`,
		`tile/../../etc/passwd`,
		`/etc/passwd`,
		`tile\note`,
	} {
		raw, err := BuildPackage([]byte("bundle"), []byte("checkpoint"), []Tile{{
			Path: path, Bytes: []byte("abcdefghij"),
		}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePackage(raw); !errors.Is(err, ErrMalformedBundle) {
			t.Fatalf("path %q: %v", path, err)
		}
	}
}

func TestVerifyJSONRejectsWrongTrustRoot(t *testing.T) {
	payload := []byte("{\"version\":1, \"keep\":\"exact bytes\"}")
	pkg := mustDecisionPackage(t, trustEnvelope(t, payload))
	wrong := "sha256:" + strings.Repeat("ab", 32)
	out := VerifyJSON(jsonRequest(t, pkg, wrong))
	if !bytes.Contains(out, []byte(`"ok":false`)) || !bytes.Contains(out, []byte(ErrWrongTrustRoot.Error())) {
		t.Fatalf("wrong root accepted: %s", out)
	}

	out = VerifyJSON(jsonRequest(t, pkg, DigestOf(payload)))
	if bytes.Contains(out, []byte(ErrWrongTrustRoot.Error())) || !bytes.Contains(out, []byte(ErrInvalidKey.Error())) {
		t.Fatalf("matching root failed for the trust root: %s", out)
	}

	var re map[string]any
	if err := json.Unmarshal(payload, &re); err != nil {
		t.Fatal(err)
	}
	reencoded, err := json.Marshal(re, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(reencoded, payload) {
		t.Fatal("fixture payload is already the re-encoding")
	}
	got, err := version1TrustDigest([][]byte{trustEnvelope(t, payload)})
	if err != nil {
		t.Fatal(err)
	}
	if got != DigestOf(payload) || got == DigestOf(reencoded) {
		t.Fatalf("digest %s hashed a re-encoding", got)
	}

	later := mustDecisionPackage(t, trustEnvelope(t, []byte(`{"version":2}`)))
	out = VerifyJSON(jsonRequest(t, later, DigestOf([]byte(`{"version":2}`))))
	if !bytes.Contains(out, []byte(ErrWrongTrustRoot.Error())) {
		t.Fatalf("missing version 1: %s", out)
	}

	two := mustDecisionPackage(t, trustEnvelope(t, payload), trustEnvelope(t, []byte(`{"version":1,"other":true}`)))
	out = VerifyJSON(jsonRequest(t, two, DigestOf(payload)))
	if !bytes.Contains(out, []byte(ErrWrongTrustRoot.Error())) {
		t.Fatalf("two version-1 payloads: %s", out)
	}
}

func TestVerifyJSONErrorCode(t *testing.T) {
	out := VerifyJSON([]byte(`{`))
	if !bytes.Contains(out, []byte(`"code":"evidence: malformed bundle"`)) || !bytes.Contains(out, []byte(`"error":`)) {
		t.Fatalf("error code: %s", out)
	}
}

func trustEnvelope(t *testing.T, payload []byte) []byte {
	t.Helper()
	raw, err := (&Envelope{
		PayloadType: "application/vnd.pqtrail.trust+json",
		Payload:     payload,
		Signatures:  []Signature{{KeyID: "k", Sig: []byte{9, 8, 7}}},
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustDecisionPackage(t *testing.T, trust ...[]byte) string {
	t.Helper()
	leaf := bytes.Repeat([]byte{1}, 32)
	names := []string{EntryCBOM, EntryEvaluation, EntryReport, "decision-0"}
	entries := make([]BundleEntry, len(names))
	for i, name := range names {
		entries[i] = BundleEntry{
			Name: name,
			Envelope: Envelope{
				PayloadType: PayloadType,
				Payload:     []byte(`{"name":"` + name + `"}`),
				Signatures:  []Signature{{KeyID: "d", Sig: []byte{byte(i + 1)}}},
			},
			LogIndex:       uint64(i),
			InclusionProof: [][]byte{},
			LeafHash:       leaf,
		}
	}
	bundle, err := (&Bundle{
		Version:    BundleVersionDecisions,
		Entries:    entries,
		Checkpoint: "checkpoint\n",
		Trust:      trust,
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBundle(bundle); err != nil {
		t.Fatalf("bundle: %v", err)
	}
	dec, err := entries[3].Envelope.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := BuildPackage(bundle, []byte("log-checkpoint\n"), nil, trust, [][]byte{dec})
	if err != nil {
		t.Fatal(err)
	}
	return string(pkg)
}

func jsonRequest(t *testing.T, pkg, trustRoot string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"package":     pkg,
		"ed25519":     "",
		"mldsa65":     "",
		"checkpoint":  "",
		"witnesses":   []string{},
		"trustRoot":   trustRoot,
		"allowLegacy": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
