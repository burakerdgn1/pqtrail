package fingerprint

import (
	"errors"
	"testing"
)

func TestPackDigestStableAndSensitive(t *testing.T) {
	files := map[string][]byte{
		"b.rego": []byte("b"),
		"a.rego": []byte("a"),
	}
	first, err := PackDigest(files)
	if err != nil {
		t.Fatal(err)
	}
	again, err := PackDigest(files)
	if err != nil || again != first {
		t.Fatalf("digest %s then %s (%v)", first, again, err)
	}
	files["a.rego"] = []byte("A")
	changed, err := PackDigest(files)
	if err != nil || changed == first {
		t.Fatalf("changed digest %s, was %s (%v)", changed, first, err)
	}
}

func TestMatchPolicyRejectsDifferentBytes(t *testing.T) {
	keyed := map[string][]byte{"tr-02102-1/rules.rego": []byte("rule")}
	digest, err := PackDigest(map[string][]byte{"rules.rego": []byte("rule")})
	if err != nil {
		t.Fatal(err)
	}
	if err := MatchPolicy("tr-02102-1", keyed, digest); err != nil {
		t.Fatal(err)
	}
	keyed["tr-02102-1/rules.rego"] = []byte("other")
	err = MatchPolicy("tr-02102-1", keyed, digest)
	if !errors.Is(err, ErrPolicyContent) || err.Error() != ErrPolicyContent.Error() {
		t.Fatalf("got %v", err)
	}
}
