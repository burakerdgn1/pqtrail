package trust

import "testing"

func FuzzParse(f *testing.F) {
	f.Add(samplePayload(f))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte("not-json"))
	f.Add([]byte{0xff, 0xfe, '{'})
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data)
		if err != nil {
			return
		}
		out, err := Marshal(doc)
		if err != nil {
			t.Fatalf("parsed document does not marshal: %v", err)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("re-marshaled document does not parse: %v", err)
		}
	})
}

func samplePayload(f *testing.F) []byte {
	f.Helper()
	ss := []*Signer{newSigner(f), newSigner(f), newSigner(f)}
	doc := Document{
		Log: Log{Origin: "pqtrail.example/log", VKeys: []string{"v"}},
		Approvers: []Approver{
			ss[0].Approver("a0", "https://idp.example/0", "s0", "high"),
			ss[1].Approver("a1", "https://idp.example/1", "s1", "low"),
			ss[2].Approver("a2", "https://idp.example/2", "s2", "info"),
		},
		Policy: Policy{CriticalApprovers: 2, MaxDays: 90},
	}
	payload, err := Init(doc)
	if err != nil {
		f.Fatal(err)
	}
	return payload
}
