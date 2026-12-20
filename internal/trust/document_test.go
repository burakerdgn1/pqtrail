package trust

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	json "encoding/json/v2"

	"pqtrail/internal/jcs"
)

func threeDoc(t *testing.T) Document {
	t.Helper()
	ss := []*Signer{newSigner(t), newSigner(t), newSigner(t)}
	return Document{
		Log: Log{Origin: "pqtrail.example/log", VKeys: []string{"log-vkey"}},
		Approvers: []Approver{
			ss[0].Approver("a0", "https://idp.example/0", "s0", "critical"),
			ss[1].Approver("a1", "https://idp.example/1", "s1", "high"),
			ss[2].Approver("a2", "https://idp.example/2", "s2", "medium"),
		},
		Policy: Policy{CriticalApprovers: 2, MaxDays: 90},
	}
}

func cloneDoc(d Document) Document {
	d.Log.VKeys = append([]string(nil), d.Log.VKeys...)
	d.TimeSources = append([]TimeSource(nil), d.TimeSources...)
	d.Approvers = append([]Approver(nil), d.Approvers...)
	return d
}

func TestInitCanonicalPayload(t *testing.T) {
	doc := threeDoc(t)
	doc.Version = 9
	doc.PreviousDigest = "sha256:" + strings.Repeat("ab", 32)
	payload, err := Init(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte("payloadType")) || bytes.Contains(payload, []byte("signatures")) {
		t.Fatal("Init returned an envelope")
	}
	canon, err := jcs.Canonicalize(payload)
	if err != nil || !bytes.Equal(canon, payload) {
		t.Fatal("Init payload is not canonical")
	}
	parsed, err := Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Version != 1 || parsed.PreviousDigest != "" {
		t.Fatalf("version %d previous %q", parsed.Version, parsed.PreviousDigest)
	}
	if !bytes.Contains(payload, []byte(`"timeSources":[]`)) {
		t.Fatal("empty timeSources not encoded as an array")
	}
	again, err := Marshal(parsed)
	if err != nil || !bytes.Equal(again, payload) {
		t.Fatal("Marshal did not reproduce the canonical payload")
	}

	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		d := cloneDoc(doc)
		d.Approvers[0].MaxSeverity = sev
		if _, err := Init(d); err != nil {
			t.Fatalf("severity %s: %v", sev, err)
		}
	}
	for _, iss := range []string{
		"https://idp.example",
		"https://idp.example/realms/pq",
		"https://idp.example:8443/realms",
		"https://idp.example/a?x=1",
	} {
		d := cloneDoc(doc)
		d.Approvers[0].OIDC.Issuer = iss
		if _, err := Init(d); err != nil {
			t.Fatalf("issuer %s: %v", iss, err)
		}
	}
	d := cloneDoc(doc)
	d.Log.VKeys = []string{strings.Repeat("k", 8192)}
	d.TimeSources = []TimeSource{{Type: "cosignature/v1", VKey: strings.Repeat("w", 4096)}}
	d.Approvers[0].OIDC.Subject = strings.Repeat("s", 256)
	d.Approvers[0].ID = "a" + strings.Repeat("b", 63)
	d.Policy.MaxDays = 1
	d.Policy.CriticalApprovers = 3
	if _, err := Init(d); err != nil {
		t.Fatal(err)
	}
}

func TestDocumentRejects(t *testing.T) {
	base := threeDoc(t)
	extra := newSigner(t).Approver("a3", "https://idp.example/3", "s3", "low")
	cases := []struct {
		name string
		err  error
		fn   func(*Document)
	}{
		{"two approvers", ErrTooFewApprovers, func(d *Document) { d.Approvers = d.Approvers[:2] }},
		{"duplicate id", ErrDuplicateIdentity, func(d *Document) { d.Approvers[1].ID = d.Approvers[0].ID }},
		{"duplicate oidc", ErrDuplicateIdentity, func(d *Document) { d.Approvers[1].OIDC = d.Approvers[0].OIDC }},
		{"duplicate ed25519", ErrDuplicateKey, func(d *Document) { d.Approvers[1].Ed25519 = d.Approvers[0].Ed25519 }},
		{"duplicate mldsa65", ErrDuplicateKey, func(d *Document) { d.Approvers[1].MLDSA65 = d.Approvers[0].MLDSA65 }},
		{"critical approvers 1", ErrBadPolicy, func(d *Document) { d.Policy.CriticalApprovers = 1 }},
		{"critical approvers 0", ErrBadPolicy, func(d *Document) { d.Policy.CriticalApprovers = 0 }},
		{"critical approvers above len", ErrBadPolicy, func(d *Document) { d.Policy.CriticalApprovers = 4 }},
		{"maxDays 0", ErrBadPolicy, func(d *Document) { d.Policy.MaxDays = 0 }},
		{"maxDays 91", ErrBadPolicy, func(d *Document) { d.Policy.MaxDays = 91 }},
		{"maxDays negative", ErrBadPolicy, func(d *Document) { d.Policy.MaxDays = -1 }},
		{"empty origin", ErrMalformed, func(d *Document) { d.Log.Origin = "" }},
		{"origin space", ErrMalformed, func(d *Document) { d.Log.Origin = "has space" }},
		{"origin tab", ErrMalformed, func(d *Document) { d.Log.Origin = "has\ttab" }},
		{"origin newline", ErrMalformed, func(d *Document) { d.Log.Origin = "has\nline" }},
		{"origin plus", ErrMalformed, func(d *Document) { d.Log.Origin = "a+b" }},
		{"no vkeys", ErrMalformed, func(d *Document) { d.Log.VKeys = nil }},
		{"empty vkey", ErrMalformed, func(d *Document) { d.Log.VKeys = []string{""} }},
		{"long vkey", ErrMalformed, func(d *Document) { d.Log.VKeys = []string{strings.Repeat("k", 8193)} }},
		{"duplicate vkey", ErrMalformed, func(d *Document) { d.Log.VKeys = []string{"same", "same"} }},
		{"bad time type", ErrMalformed, func(d *Document) {
			d.TimeSources = []TimeSource{{Type: "rfc3161", VKey: "w"}}
		}},
		{"empty time vkey", ErrMalformed, func(d *Document) {
			d.TimeSources = []TimeSource{{Type: "cosignature/v1", VKey: ""}}
		}},
		{"long time vkey", ErrMalformed, func(d *Document) {
			d.TimeSources = []TimeSource{{Type: "cosignature/v1", VKey: strings.Repeat("w", 4097)}}
		}},
		{"duplicate time vkey", ErrMalformed, func(d *Document) {
			d.TimeSources = []TimeSource{
				{Type: "cosignature/v1", VKey: "w"},
				{Type: "cosignature/v1", VKey: "w"},
			}
		}},
		{"bad id", ErrMalformed, func(d *Document) { d.Approvers[0].ID = "Alice" }},
		{"id leading hyphen", ErrMalformed, func(d *Document) { d.Approvers[0].ID = "-a" }},
		{"id too long", ErrMalformed, func(d *Document) { d.Approvers[0].ID = "a" + strings.Repeat("b", 64) }},
		{"http issuer", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Issuer = "http://idp.example" }},
		{"issuer userinfo", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Issuer = "https://user:pass@idp.example" }},
		{"issuer fragment", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Issuer = "https://idp.example/#x" }},
		{"issuer empty host", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Issuer = "https:///missing" }},
		{"empty issuer", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Issuer = "" }},
		{"empty subject", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Subject = "" }},
		{"long subject", ErrMalformed, func(d *Document) { d.Approvers[0].OIDC.Subject = strings.Repeat("s", 257) }},
		{"bad severity", ErrMalformed, func(d *Document) { d.Approvers[0].MaxSeverity = "Critical" }},
		{"missing ed25519", ErrMalformed, func(d *Document) { d.Approvers[0].Ed25519 = "" }},
		{"bad ed25519", ErrMalformed, func(d *Document) { d.Approvers[0].Ed25519 = "!!!!" }},
		{"bad mldsa65", ErrMalformed, func(d *Document) { d.Approvers[0].MLDSA65 = "YQ==" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := cloneDoc(base)
			tc.fn(&d)
			_, err := Init(d)
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
		})
	}

	d := cloneDoc(base)
	d.Approvers = append(d.Approvers, extra)
	d.Approvers[3].Ed25519 = d.Approvers[0].Ed25519
	if _, err := Init(d); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("duplicate key across a larger set: %v", err)
	}

	raw, err := Init(base)
	if err != nil {
		t.Fatal(err)
	}
	spaced := append([]byte("{ "), raw[1:]...)
	canon, err := jcs.Canonicalize(spaced)
	if err != nil || bytes.Equal(canon, spaced) {
		t.Fatal("spacing fixture")
	}
	if _, err := Parse(spaced); !errors.Is(err, ErrMalformed) {
		t.Fatalf("non-canonical: %v", err)
	}
	dup := append([]byte(`{"version":1,`), raw[1:]...)
	if _, err := Parse(dup); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate member: %v", err)
	}
	withExtra := recanon(t, raw, func(m map[string]any) { m["extra"] = true })
	if _, err := Parse(withExtra); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unknown member: %v", err)
	}
	nested := recanon(t, raw, func(m map[string]any) {
		apps := m["approvers"].([]any)
		apps[0].(map[string]any)["extra"] = true
	})
	if _, err := Parse(nested); !errors.Is(err, ErrMalformed) {
		t.Fatalf("nested unknown member: %v", err)
	}
	nullTS := recanon(t, raw, func(m map[string]any) { m["timeSources"] = nil })
	if _, err := Parse(nullTS); !errors.Is(err, ErrMalformed) {
		t.Fatalf("null timeSources: %v", err)
	}
	omitted := recanon(t, raw, func(m map[string]any) { delete(m, "policy") })
	if _, err := Parse(omitted); !errors.Is(err, ErrMalformed) {
		t.Fatalf("omitted policy: %v", err)
	}

	m := cloneDoc(base)
	m.Version = 1
	m.PreviousDigest = "sha256:" + strings.Repeat("ab", 32)
	if _, err := Marshal(&m); !errors.Is(err, ErrMalformed) {
		t.Fatalf("v1 previousDigest: %v", err)
	}
	m.Version = 2
	m.PreviousDigest = ""
	if _, err := Marshal(&m); !errors.Is(err, ErrMalformed) {
		t.Fatalf("v2 empty previousDigest: %v", err)
	}
	m.PreviousDigest = "sha256:" + strings.Repeat("AA", 32)
	if _, err := Marshal(&m); !errors.Is(err, ErrMalformed) {
		t.Fatalf("uppercase digest: %v", err)
	}
	m.Version = 0
	m.PreviousDigest = ""
	if _, err := Marshal(&m); !errors.Is(err, ErrMalformed) {
		t.Fatalf("version 0: %v", err)
	}
}

func TestUpdateApproverCount(t *testing.T) {
	base := threeDoc(t)
	v1, err := Init(base)
	if err != nil {
		t.Fatal(err)
	}
	two := cloneDoc(base)
	two.Approvers = two.Approvers[:2]
	raw, err := Update(v1, two)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Version != 2 || parsed.PreviousDigest != Digest(v1) {
		t.Fatalf("version %d digest %q", parsed.Version, parsed.PreviousDigest)
	}
	one := cloneDoc(base)
	one.Approvers = one.Approvers[:1]
	if _, err := Update(v1, one); !errors.Is(err, ErrTooFewApprovers) {
		t.Fatalf("one approver: %v", err)
	}
	if _, err := Update([]byte(`{"version":1}`), base); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad previous: %v", err)
	}
}

func recanon(t *testing.T, payload []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatal(err)
	}
	mutate(m)
	raw, err := json.Marshal(&m, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	c, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
