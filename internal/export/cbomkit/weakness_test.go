package cbomkit

import (
	"encoding/json"
	"strings"
	"testing"
)

// weaknessCBOM holds the classical weaknesses the CBOMkit contribution must
// report as uncompliant, plus one recommended hash that stays not applicable.
func weaknessCBOM(t *testing.T) []byte {
	t.Helper()
	aesECB := asset("aes-ecb", "AES-128-ECB", "block-cipher")
	aesProps := aesECB["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	aesProps["algorithmFamily"], aesProps["parameterSetIdentifier"], aesProps["mode"] = "AES", "128", "ecb"

	tdes := asset("3des", "DES-EDE3-CBC", "block-cipher")
	tdesProps := tdes["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	tdesProps["algorithmFamily"], tdesProps["mode"] = "3DES", "cbc"

	sha1sig := asset("sha1-sig", "RSASSA-PKCS1-SHA-1", "signature")
	sha1sig["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["algorithmFamily"] = "RSASSA-PKCS1"

	rsa := asset("rsa2048", "RSA-2048", "pke")
	rsa["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["parameterSetIdentifier"] = "2048"

	sha256 := asset("sha256", "SHA-256", "hash")
	sha256["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["algorithmFamily"] = "SHA-2"

	md5 := asset("md5", "MD5", "hash")
	md5["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["algorithmFamily"] = "MD5"

	raw, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.7",
		"components": []any{
			md5,
			sha1sig,
			aesECB,
			tdes,
			asset("rc4", "RC4", "stream-cipher"),
			rsa,
			sha256,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// CBOMkit 2.5.0 marks quantum-vulnerable and unknown as uncompliant and na as
// Not Applicable (OPAResult.java). MD5, a SHA-1 signature, AES-ECB, 3DES, RC4
// and short RSA must not be na. Every finding keeps the TR-02102-1 section.
func TestTR021021WeaknessesAreUncompliant(t *testing.T) {
	trRef := trPolicy(t)
	query := cbomkitQuery(t, trRef.Name, exportDir(t, trRef, date))
	raw := query(wrapInput(weaknessCBOM(t)))
	findings, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings")
	}

	wantUncompliant := map[string]string{
		"md5":      "TR02102-1-MD5",
		"sha1-sig": "TR02102-1-SHA1",
		"aes-ecb":  "TR02102-1-ECB",
		"3des":     "TR02102-1-DES",
		"rc4":      "TR02102-1-RC4",
		"rsa2048":  "TR02102-1-RSA-KEYLEN",
	}
	gotRule := map[string]bool{}
	gotResult := map[string]string{}
	for _, f := range findings {
		if f.Value == nil || !strings.Contains(*f.Value, "BSI TR-02102-1") || !strings.Contains(*f.Value, " section ") {
			t.Errorf("%s %s: value lacks TR-02102-1 section citation: %v", deref(f.BomRef), deref(f.Rule), f.Value)
		}
		if f.BomRef != nil && f.Rule != nil {
			gotRule[*f.BomRef+" "+*f.Rule] = true
		}
		if f.BomRef != nil && f.Result != nil {
			if prev, ok := gotResult[*f.BomRef]; ok && prev != *f.Result {
				t.Errorf("%s: mixed results %s and %s", *f.BomRef, prev, *f.Result)
			}
			gotResult[*f.BomRef] = *f.Result
		}
	}
	for ref, rule := range wantUncompliant {
		if !gotRule[ref+" "+rule] {
			t.Errorf("%s: missing rule %s", ref, rule)
		}
		got := gotResult[ref]
		if got != QuantumVulnerable {
			t.Errorf("%s: result %q, want quantum-vulnerable (CBOMkit uncompliant)", ref, got)
		}
	}
	if gotResult["sha256"] != NotApplicable {
		t.Errorf("sha256: result %q, want na for a recommended hash with only info findings", gotResult["sha256"])
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
