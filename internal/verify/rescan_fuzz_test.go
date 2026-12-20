package verify

import "testing"

func FuzzVerifyDiffStatement(f *testing.F) {
	f.Add([]byte(`{}`), []byte(`{}`), []byte(`{`))
	f.Add([]byte("pkg-a"), []byte("pkg-b"), []byte(`{"_type":"https://in-toto.io/Statement/v1"}`))
	f.Fuzz(func(t *testing.T, prev, next, stmt []byte) {
		_ = VerifyDiff(prev, next, stmt)
	})
}
