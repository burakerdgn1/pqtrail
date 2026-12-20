package approval

import (
	"errors"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

func goodIdentity() Identity {
	return Identity{ID: "alice", Issuer: "https://idp.example/alice", Subject: "alice"}
}

func goodDigest() string {
	return "sha256:" + strings.Repeat("ab", 32)
}

func goodRequest() Request {
	return Request{
		Kind:        KindRiskAcceptance,
		Fingerprint: goodDigest(),
		Severity:    "high",
		Issued:      "2026-01-01",
		Expires:     "2026-03-01",
		Reason:      "bounded acceptance",
		TrustDigest: "sha256:" + strings.Repeat("cd", 32),
		Requester:   goodIdentity(),
	}
}

func goodAction() Request {
	r := goodRequest()
	r.Kind = KindAction
	r.Fingerprint = ""
	r.Action = &Action{Type: "rotate-tls", ParametersDigest: goodDigest(), Target: "edge-1"}
	return r
}

func TestNewStatements(t *testing.T) {
	st, err := NewRequest(goodRequest())
	if err != nil {
		t.Fatal(err)
	}
	if st.PredicateType != PredicateRequest || len(st.Subject) != 1 || st.Subject[0].Name != subjectRequest {
		t.Fatalf("request statement %+v", st)
	}
	if "sha256:"+st.Subject[0].Digest["sha256"] != evidence.DigestOf(st.Predicate) {
		t.Fatal("subject digest is not the predicate")
	}
	if evidence.DigestOf(mustMarshal(t, st)) == evidence.DigestOf(st.Predicate) {
		t.Fatal("statement digest collapsed to the predicate")
	}
	parsed, err := parseRequestPredicate(st.Predicate)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Version != VersionRequest || parsed.Kind != KindRiskAcceptance {
		t.Fatalf("parsed %+v", parsed)
	}

	action, err := NewRequest(goodAction())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(action.Predicate), "fingerprint") {
		t.Fatal("action predicate kept fingerprint")
	}
	zeroDay := goodRequest()
	zeroDay.Expires = zeroDay.Issued
	if _, err := NewRequest(zeroDay); err != nil {
		t.Fatal(err)
	}
	long := goodRequest()
	long.Issued, long.Expires = "2026-01-01", "2026-04-02"
	if _, err := NewRequest(long); err != nil {
		t.Fatal("constructor must not apply policy.MaxDays")
	}
	onDeadline := goodRequest()
	onDeadline.Deadline = onDeadline.Expires
	if _, err := NewRequest(onDeadline); err != nil {
		t.Fatal(err)
	}

	reqDigest := evidence.DigestOf(mustMarshal(t, st))
	ap, err := NewApproval(Approval{RequestDigest: reqDigest, TrustDigest: goodDigest(), Approver: goodIdentity()})
	if err != nil {
		t.Fatal(err)
	}
	if ap.PredicateType != PredicateApproval || !strings.Contains(string(ap.Predicate), VersionApproval) {
		t.Fatalf("approval predicate %s", ap.Predicate)
	}
	rev, err := NewRevocation(Revocation{RequestDigest: reqDigest, TrustDigest: goodDigest(), Approver: goodIdentity()})
	if err != nil {
		t.Fatal(err)
	}
	if rev.PredicateType != PredicateRevocation || !strings.Contains(string(rev.Predicate), VersionRevocation) {
		t.Fatalf("revocation predicate %s", rev.Predicate)
	}
	cons, err := NewConsumption(Consumption{RequestDigest: reqDigest, ParametersDigest: goodDigest(), TrustDigest: goodDigest()})
	if err != nil {
		t.Fatal(err)
	}
	if cons.PredicateType != PredicateConsumption || strings.Contains(string(cons.Predicate), "approver") {
		t.Fatalf("consumption predicate %s", cons.Predicate)
	}

	_, err = SignStatement(nil, st)
	if !errors.Is(err, trust.ErrInvalidKey) {
		t.Fatalf("nil signer: %v", err)
	}
	_, err = SignStatement(nil, nil)
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("nil statement: %v", err)
	}
}

func TestNewRequestRejects(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Request)
	}{
		{"risk with action", func(r *Request) {
			r.Action = &Action{Type: "rotate-tls", ParametersDigest: goodDigest(), Target: "edge"}
		}},
		{"risk without fingerprint", func(r *Request) { r.Fingerprint = "" }},
		{"bad fingerprint", func(r *Request) { r.Fingerprint = "sha256:ABCD" }},
		{"action with fingerprint", func(r *Request) {
			*r = goodAction()
			r.Fingerprint = goodDigest()
		}},
		{"action without action", func(r *Request) { *r = goodAction(); r.Action = nil }},
		{"bad action type", func(r *Request) { *r = goodAction(); r.Action.Type = "NO" }},
		{"empty target", func(r *Request) { *r = goodAction(); r.Action.Target = "" }},
		{"target control", func(r *Request) { *r = goodAction(); r.Action.Target = "edge\n" }},
		{"target too long", func(r *Request) { *r = goodAction(); r.Action.Target = strings.Repeat("a", 257) }},
		{"bad parameters digest", func(r *Request) { *r = goodAction(); r.Action.ParametersDigest = "sha256:zz" }},
		{"expires before issued", func(r *Request) { r.Issued, r.Expires = "2026-05-01", "2026-04-01" }},
		{"bad date", func(r *Request) { r.Issued = "2026-02-29" }},
		{"date with time", func(r *Request) { r.Issued = "2026-01-01T00:00:00Z" }},
		{"short date", func(r *Request) { r.Expires = "2026-1-01" }},
		{"empty reason", func(r *Request) { r.Reason = "" }},
		{"reason control", func(r *Request) { r.Reason = "bad\nreason" }},
		{"reason invalid utf8", func(r *Request) { r.Reason = string([]byte{0xff}) }},
		{"reason too long", func(r *Request) { r.Reason = strings.Repeat("a", 501) }},
		{"bad severity", func(r *Request) { r.Severity = "severe" }},
		{"bad kind", func(r *Request) { r.Kind = "other" }},
		{"bad version", func(r *Request) { r.Version = VersionApproval }},
		{"bad id", func(r *Request) { r.Requester.ID = "Alice" }},
		{"empty id", func(r *Request) { r.Requester.ID = "" }},
		{"id leading hyphen", func(r *Request) { r.Requester.ID = "-a" }},
		{"http issuer", func(r *Request) { r.Requester.Issuer = "http://idp.example/alice" }},
		{"issuer user", func(r *Request) { r.Requester.Issuer = "https://user@idp.example/alice" }},
		{"issuer fragment", func(r *Request) { r.Requester.Issuer = "https://idp.example/alice#x" }},
		{"issuer space", func(r *Request) { r.Requester.Issuer = "https://idp.example/alice x" }},
		{"subject space", func(r *Request) { r.Requester.Subject = "has space" }},
		{"empty subject", func(r *Request) { r.Requester.Subject = "" }},
		{"subject too long", func(r *Request) { r.Requester.Subject = strings.Repeat("a", 257) }},
		{"bad trust digest", func(r *Request) { r.TrustDigest = "sha256:ABC" }},
		{"bad deadline", func(r *Request) { r.Deadline = "2026-13-01" }},
		{"expires after deadline", func(r *Request) { r.Deadline = "2026-02-01" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := goodRequest()
			tc.edit(&r)
			_, err := NewRequest(r)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
	ok := goodRequest()
	ok.Reason = strings.Repeat("a", 500)
	ok.Requester.Subject = strings.Repeat("b", 256)
	ok.Deadline = ok.Expires
	if _, err := NewRequest(ok); err != nil {
		t.Fatal(err)
	}
	leap := goodRequest()
	leap.Issued, leap.Expires = "2028-02-29", "2028-03-01"
	if _, err := NewRequest(leap); err != nil {
		t.Fatal(err)
	}
}

func TestNewDecisionRejects(t *testing.T) {
	ok := Approval{RequestDigest: goodDigest(), TrustDigest: goodDigest(), Approver: goodIdentity()}
	badApproval := []Approval{
		{Version: VersionRevocation, RequestDigest: ok.RequestDigest, TrustDigest: ok.TrustDigest, Approver: ok.Approver},
		{RequestDigest: "nope", TrustDigest: ok.TrustDigest, Approver: ok.Approver},
		{RequestDigest: ok.RequestDigest, TrustDigest: ok.TrustDigest, Approver: Identity{ID: "A", Issuer: ok.Approver.Issuer, Subject: ok.Approver.Subject}},
	}
	for _, a := range badApproval {
		if _, err := NewApproval(a); !errors.Is(err, ErrMalformed) {
			t.Fatalf("approval %+v: %v", a, err)
		}
	}
	badRevocation := []Revocation{
		{Version: VersionApproval, RequestDigest: ok.RequestDigest, TrustDigest: ok.TrustDigest, Approver: ok.Approver},
		{RequestDigest: "nope", TrustDigest: ok.TrustDigest, Approver: ok.Approver},
		{RequestDigest: ok.RequestDigest, TrustDigest: ok.TrustDigest, Approver: Identity{ID: "A", Issuer: ok.Approver.Issuer, Subject: ok.Approver.Subject}},
	}
	for _, r := range badRevocation {
		if _, err := NewRevocation(r); !errors.Is(err, ErrMalformed) {
			t.Fatalf("revocation %+v: %v", r, err)
		}
	}
	if _, err := NewConsumption(Consumption{RequestDigest: "sha256:ab", ParametersDigest: goodDigest(), TrustDigest: goodDigest()}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("consumption: %v", err)
	}
}

func TestParseRequestPredicate(t *testing.T) {
	st, err := NewRequest(goodRequest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRequestPredicate(st.Predicate); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"null", `null`},
		{"array", `[]`},
		{"unknown", `{"version":"pqtrail-approval-request/v0.1","kind":"risk-acceptance","fingerprint":"` + goodDigest() + `","severity":"low","issued":"2026-01-01","expires":"2026-01-02","reason":"r","trustDigest":"` + goodDigest() + `","requester":{"id":"alice","issuer":"https://idp.example/alice","subject":"alice"},"extra":1}`},
		{"duplicate", `{"version":"pqtrail-approval-request/v0.1","version":"pqtrail-approval-request/v0.1"}`},
		{"empty fingerprint", `{"version":"pqtrail-approval-request/v0.1","kind":"action","fingerprint":"","action":{"type":"rotate-tls","parametersDigest":"` + goodDigest() + `","target":"edge"},"severity":"low","issued":"2026-01-01","expires":"2026-01-02","reason":"r","trustDigest":"` + goodDigest() + `","requester":{"id":"alice","issuer":"https://idp.example/alice","subject":"alice"}}`},
		{"empty deadline", `{"version":"pqtrail-approval-request/v0.1","kind":"risk-acceptance","fingerprint":"` + goodDigest() + `","severity":"low","deadline":"","issued":"2026-01-01","expires":"2026-01-02","reason":"r","trustDigest":"` + goodDigest() + `","requester":{"id":"alice","issuer":"https://idp.example/alice","subject":"alice"}}`},
		{"nested unknown", `{"version":"pqtrail-approval-request/v0.1","kind":"action","action":{"type":"rotate-tls","parametersDigest":"` + goodDigest() + `","target":"edge","extra":true},"severity":"low","issued":"2026-01-01","expires":"2026-01-02","reason":"r","trustDigest":"` + goodDigest() + `","requester":{"id":"alice","issuer":"https://idp.example/alice","subject":"alice"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseRequestPredicate([]byte(tc.raw))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCovers(t *testing.T) {
	if !covers("critical", "info") || !covers("high", "high") || !covers("low", "info") {
		t.Fatal("expected cover")
	}
	if covers("medium", "high") || covers("info", "critical") || covers("nope", "low") || covers("low", "nope") {
		t.Fatal("unexpected cover")
	}
}

func mustMarshal(t *testing.T, st *evidence.Statement) []byte {
	t.Helper()
	b, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
