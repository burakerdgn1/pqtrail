package fingerprint

import (
	"bytes"
	"errors"
	"testing"
)

const (
	digA  = "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"
	digB  = "sha256:1a1040b16a26088a7ee1edca7759e3fe1fecf5fc6f64b0302e8ca5a330359390"
	ruleA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ruleB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	bareA = "d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"
)

func mustFingerprint(t *testing.T, asset, rule, content string, locs ...Location) string {
	t.Helper()
	h, err := Fingerprint(asset, rule, content, locs)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	again, err := Fingerprint(asset, rule, content, locs)
	if err != nil || again != h {
		t.Fatalf("Fingerprint not stable: %q then %q (%v)", h, again, err)
	}
	return h
}

func TestFingerprintSensitiveToPathSnippetCountAndRule(t *testing.T) {
	base := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA, CodeLocation{Path: "a.js", Snippet: digA})

	if got := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA, CodeLocation{Path: "b.js", Snippet: digA}); got == base {
		t.Fatal("path change left the fingerprint unchanged")
	}
	if got := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA, CodeLocation{Path: "a.js", Snippet: digB}); got == base {
		t.Fatal("snippet change left the fingerprint unchanged")
	}
	if got := mustFingerprint(t, "crypto:md5", "RULE-A", ruleB, CodeLocation{Path: "a.js", Snippet: digA}); got == base {
		t.Fatal("rule-content change left the fingerprint unchanged")
	}
	twice := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA,
		CodeLocation{Path: "a.js", Snippet: digA},
		CodeLocation{Path: "a.js", Snippet: digA},
	)
	if twice == base {
		t.Fatal("a second identical location left the fingerprint unchanged")
	}

	swapped := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA,
		CodeLocation{Path: "b.js", Snippet: digB},
		CodeLocation{Path: "a.js", Snippet: digA},
	)
	ordered := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA,
		CodeLocation{Path: "a.js", Snippet: digA},
		CodeLocation{Path: "b.js", Snippet: digB},
	)
	if swapped != ordered {
		t.Fatal("location order changed the fingerprint; locations are a multiset")
	}
}

func TestFingerprintCanonicalHasNoLine(t *testing.T) {
	locs := []Location{CodeLocation{Path: "index.js", Snippet: digA}}
	canon, err := canonical("crypto:md5", "RULE-A", ruleA, locs)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(canon, []byte(`"line"`)) {
		t.Fatalf("canonical JSON contains a line field: %s", canon)
	}
	if !bytes.Contains(canon, []byte(`"v":1`)) {
		t.Fatalf("canonical JSON = %s", canon)
	}
	h1 := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA, locs...)
	h2 := mustFingerprint(t, "crypto:md5", "RULE-A", ruleA, locs...)
	if h1 != h2 {
		t.Fatal("repeating the call changed the fingerprint")
	}
}

func TestFingerprintRejectsMalformedDigests(t *testing.T) {
	good := CodeLocation{Path: "a.js", Snippet: digA}
	cases := []struct {
		name    string
		content string
		loc     Location
	}{
		{"rule content", "sha256:abcd", good},
		{"rule content bare", bareA, good},
		{"snippet", ruleA, CodeLocation{Path: "a.js", Snippet: "sha256:ABCD" + bareA[4:]}},
		{"spki", ruleA, SPKILocation{Path: "a.pem", SPKI: "nope"}},
		{"cert", ruleA, CertLocation{Path: "a.crt", Cert: "sha256:" + bareA + "aa"}},
		{"image", ruleA, ImageLocation{Image: "img", Path: "a", Fingerprint: ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Fingerprint("asset", "RULE", tc.content, []Location{tc.loc}); err == nil {
				t.Fatal("accepted a malformed digest")
			} else if errors.Is(err, ErrUnhashable) {
				t.Fatalf("malformed digest returned ErrUnhashable: %v", err)
			}
		})
	}
}
