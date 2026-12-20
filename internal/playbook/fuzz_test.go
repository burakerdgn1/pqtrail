package playbook

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte(validPlaybookJSON()))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"schema":"pqtrail-playbook/v0.1"}`))
	f.Add([]byte("not-json"))
	f.Add([]byte("schema: pqtrail-playbook/v0.1\nid: x\n"))
	f.Add([]byte{0xff, 0xfe, '{'})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		if p == nil {
			t.Fatal("Parse returned nil playbook without error")
		}
		if p.ID == "" || p.Version == "" || len(p.Steps) == 0 {
			t.Fatalf("accepted incomplete playbook: %+v", p)
		}
	})
}

func FuzzMatch(f *testing.F) {
	f.Add("TR02102-1-MD5", "MD5", "hash", "MD5")
	f.Add("TR02102-1-HASH", "SHA-256", "hash", "SHA-2")
	f.Add("TR02102-1-CLASSIC-SIG", "RSASSA-PKCS1-SHA-256", "signature", "RSASSA-PKCS1")
	f.Add("TR02102-2-TLS12", "TLS 1.2", "protocol", "")
	f.Add("", "", "", "")
	f.Add("unknown", "x", "y", "z")
	f.Fuzz(func(t *testing.T, rule, name, prim, family string) {
		finding := Finding{RuleID: rule, AssetName: name, Primitive: prim, Family: family}
		_, _ = Match(finding, nil)
		p, err := Parse([]byte(validPlaybookJSON()))
		if err != nil {
			t.Fatalf("seed playbook: %v", err)
		}
		_, _ = Match(finding, []Playbook{*p})
	})
}
