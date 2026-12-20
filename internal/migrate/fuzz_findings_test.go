package migrate

import "testing"

func FuzzParseFindings(f *testing.F) {
	f.Add([]byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5"}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseFindings(raw)
	})
}
