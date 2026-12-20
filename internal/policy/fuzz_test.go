package policy

import "testing"

// FuzzParseRef: no panic, and every accepted ref round-trips through String.
func FuzzParseRef(f *testing.F) {
	for _, s := range []string{"tr-02102-1@2026-01", "a@b", "@", "x@", "@y", "../x@1", "a@b@c", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRef(s)
		if err != nil {
			return
		}
		r2, err := ParseRef(r.String())
		if err != nil || r2 != r {
			t.Fatalf("round trip %q -> %q: %v", s, r.String(), err)
		}
	})
}
