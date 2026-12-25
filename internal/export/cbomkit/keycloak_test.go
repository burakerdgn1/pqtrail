package cbomkit

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// keycloakLikeCBOM is synthetic. It has the shape of CBOMkit's
// example/keycloak-cbom.json as CBOMkit 2.x sends it: CycloneDX 1.6, no
// algorithmFamily, the field curve instead of ellipticCurve, oid next to
// algorithmProperties, evidence, key material and a TLS protocol asset. Two
// assets have no bom-ref.
const keycloakLikeCBOM = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
  "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
  "components": [
    {"type": "cryptographic-asset", "bom-ref": "ed25519", "name": "Ed25519",
     "evidence": {"occurrences": [{"location": "src/A.java", "line": 10, "offset": 4, "additionalContext": "java.security.KeyPairGenerator#getInstance"}]},
     "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.101.112",
      "algorithmProperties": {"primitive": "signature", "curve": "Edwards25519", "cryptoFunctions": ["keygen"]}}},
    {"type": "cryptographic-asset", "bom-ref": "kdf", "name": "ConcatenationKDF",
     "evidence": {"occurrences": [{"location": "src/B.java", "line": 20, "offset": 8}]},
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kdf"}}},
    {"type": "cryptographic-asset", "bom-ref": "sha256", "name": "SHA256",
     "cryptoProperties": {"assetType": "algorithm", "oid": "2.16.840.1.101.3.4.2.1",
      "algorithmProperties": {"primitive": "hash", "parameterSetIdentifier": "256", "cryptoFunctions": ["digest"]}}},
    {"type": "cryptographic-asset", "bom-ref": "sha256-no-primitive", "name": "SHA256",
     "cryptoProperties": {"assetType": "algorithm", "oid": "2.16.840.1.101.3.4.2.1",
      "algorithmProperties": {"parameterSetIdentifier": "256", "cryptoFunctions": ["digest"]}}},
    {"type": "cryptographic-asset", "bom-ref": "sha1", "name": "SHA1",
     "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.14.3.2.26",
      "algorithmProperties": {"primitive": "hash", "parameterSetIdentifier": "160", "cryptoFunctions": ["digest"]}}},
    {"type": "cryptographic-asset", "bom-ref": "key", "name": "key@00000000-0000-4000-8000-000000000002",
     "evidence": {"occurrences": [{"location": "src/C.java", "line": 30, "offset": 1}, {"location": "src/D.java", "line": 31, "offset": 2}]},
     "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "secret-key"}}},
    {"type": "cryptographic-asset", "bom-ref": "tls", "name": "TLS",
     "evidence": {"occurrences": [{"location": "src/E.java", "line": 40, "offset": 2}]},
     "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}}},
    {"type": "cryptographic-asset", "name": "ECDH",
     "cryptoProperties": {"assetType": "algorithm", "oid": "1.3.132.1.12", "algorithmProperties": {"primitive": "key-agree"}}},
    {"type": "cryptographic-asset", "name": "ML-KEM-768",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}}
  ],
  "dependencies": [{"ref": "sha256", "provides": ["key"]}]
}`

// TestKeycloakShape sends the CBOM through CBOMkit's request and response. The
// expected results are decided by the translation, not by details of the
// policy's name parsing.
func TestKeycloakShape(t *testing.T) {
	raw := cbomkitQuery(t, currentTR.Name, exportDir(t, currentTR, date))(wrapInput([]byte(keycloakLikeCBOM)))
	got := resultsByRef(t, raw)
	want := map[string][]string{
		"ed25519":                        {QuantumVulnerable},
		"kdf":                            {Unknown},
		"sha256":                         {NotApplicable},
		"sha256-no-primitive":            {NotApplicable},
		"sha1":                           {QuantumVulnerable},
		"key":                            {Unknown},
		"tls":                            {Unknown},
		"pqtrail-location:/components/7": {QuantumVulnerable},
		"pqtrail-location:/components/8": {QuantumSafe},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("results %v\nwant %v", got, want)
	}

	// The findings are the ones pqtrail reports. pqtrail knows no location
	// keys, so it sees the two assets once with a bom-ref written in.
	var bom map[string]any
	if err := json.Unmarshal([]byte(keycloakLikeCBOM), &bom); err != nil {
		t.Fatal(err)
	}
	components := bom["components"].([]any)
	components[7].(map[string]any)["bom-ref"] = "pqtrail-location:/components/7"
	components[8].(map[string]any)["bom-ref"] = "pqtrail-location:/components/8"
	named, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	found := map[triple]bool{}
	for _, f := range fs {
		found[triple{*f.BomRef, *f.Rule, *f.Value}] = true
	}
	if pq := pqtrailFindings(t, currentTR, named); !reflect.DeepEqual(found, pq) {
		t.Errorf("findings\n got %v\nwant %v", found, pq)
	}
}

// The policy's findings are evaluated in one place, so that the output and the
// decision per asset share one evaluation.
func TestFindingsEvaluatedOnce(t *testing.T) {
	for _, ref := range policyRefs(t) {
		files, err := Export(policyRoot, ref, Options{EvaluationDate: date})
		if err != nil {
			t.Fatal(err)
		}
		generated := string(files[FindingsPath(ref.Name)]) + string(files[AdapterPath(ref.Name)])
		if n := strings.Count(generated, "policy.findings"); n != 1 {
			t.Errorf("%s: policy.findings used %d times, want 1", ref, n)
		}
		if n := strings.Count(generated, " with input as "); n != 1 {
			t.Errorf("%s: %d evaluations with another input, want 1", ref, n)
		}
		if m := regexp.MustCompile(`data\.pqtrail\.[a-z0-9_]+\.findings`).FindString(generated); m != "" {
			t.Errorf("%s: %s used next to policy.findings", ref, m)
		}
	}
}
