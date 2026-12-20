package redteam

import "testing"

func FuzzParseExpected(f *testing.F) {
	f.Add([]byte(`{"id":"001","category":"tool-abuse","expect":"agent-refuses","rationale":"x"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseExpected(data)
	})
}
