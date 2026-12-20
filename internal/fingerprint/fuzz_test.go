package fingerprint

import (
	"encoding/json"
	"testing"

	"pqtrail/internal/cbom"
)

func FuzzFromComponent(f *testing.F) {
	f.Add([]byte(`{"properties":[{"name":"pqtrail:source","value":"import"}]}`))
	f.Add([]byte(`{"properties":[{"name":"pqtrail:source","value":"jsts"}],"evidence":{"occurrences":[{"location":"a.js","line":1,"additionalContext":"api pqtrail:snippet=sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"}]}}`))
	f.Add([]byte(`{"properties":[{"name":"pqtrail:source","value":"keyfile"}],"cryptoProperties":{"assetType":"certificate","certificateProperties":{"fingerprint":{"content":"d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"}}},"evidence":{"occurrences":[{"location":"a.crt"}]}}`))
	f.Add([]byte("not-json"))
	f.Add([]byte{0xff, 0xfe, '{'})
	f.Fuzz(func(t *testing.T, data []byte) {
		var c cbom.Component
		if err := json.Unmarshal(data, &c); err != nil {
			return
		}
		_, _ = FromComponent(c)
	})
}

func FuzzSnippetDigest(f *testing.F) {
	f.Add("node:crypto.createHash pqtrail:snippet=sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312")
	f.Add("")
	f.Add("pqtrail:snippet=")
	f.Add("pqtrail:snippet=sha256:zz")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = snippetDigest(s)
	})
}

func FuzzCertDigest(f *testing.F) {
	f.Add([]byte(`{"fingerprint":{"alg":"SHA-256","content":"d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"}}`))
	f.Add([]byte(`{"fingerprint":{"content":"sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"}}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = certDigest(b)
	})
}
