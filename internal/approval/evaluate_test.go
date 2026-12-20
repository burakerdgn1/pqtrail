package approval

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

const (
	alice = 0 // critical
	bob   = 1 // critical
	dave  = 2 // high
	cara  = 3 // medium
)

type person struct {
	signer              *trust.Signer
	id, issuer, subject string
	sev                 string
}

type world struct {
	t      *testing.T
	people []person
	doc    *trust.Document
	digest string
	log    *evidence.Signer
	ver    *evidence.Verifier
	fp     string
	params string
	other  string
}

func newApprover(t *testing.T) *trust.Signer {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newWorld(t *testing.T) *world {
	t.Helper()
	sevs := []string{"critical", "critical", "high", "medium"}
	people := make([]person, len(sevs))
	approvers := make([]trust.Approver, len(sevs))
	for i, sev := range sevs {
		s := newApprover(t)
		id := fmt.Sprintf("a%d", i)
		issuer := "https://idp.example/" + id
		subject := "sub-" + id
		people[i] = person{signer: s, id: id, issuer: issuer, subject: subject, sev: sev}
		approvers[i] = s.Approver(id, issuer, subject, sev)
	}
	payload, err := trust.Init(trust.Document{
		Log:         trust.Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := payload
	for _, p := range people {
		signed, err = trust.Sign(signed, p.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := trust.VerifyChain([][]byte{signed}, trust.Digest(payload)); err != nil {
		t.Fatal(err)
	}
	doc, err := trust.Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := evidence.GenerateKeys(dir); err != nil {
		t.Fatal(err)
	}
	ls, err := evidence.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &world{
		t: t, people: people, doc: doc, digest: trust.Digest(payload),
		log: ls, ver: ls.Verifier(),
		fp:     evidence.DigestOf([]byte("finding-a")),
		params: evidence.DigestOf([]byte("params-v1")),
		other:  "sha256:" + strings.Repeat("cd", 32),
	}
}

func (w *world) id(i int) Identity {
	p := w.people[i]
	return Identity{ID: p.id, Issuer: p.issuer, Subject: p.subject}
}

func (w *world) signReq(i int, r Request) *evidence.Envelope {
	w.t.Helper()
	if r.Requester == (Identity{}) {
		r.Requester = w.id(i)
	}
	if r.TrustDigest == "" {
		r.TrustDigest = w.digest
	}
	if r.Issued == "" {
		r.Issued = "2026-01-01"
	}
	if r.Expires == "" {
		r.Expires = "2026-03-01"
	}
	if r.Reason == "" {
		r.Reason = "bounded acceptance"
	}
	st, err := NewRequest(r)
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := SignStatement(w.people[i].signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) risk(i int, fp, sev string) Request {
	return Request{Kind: KindRiskAcceptance, Fingerprint: fp, Severity: sev, Requester: w.id(i)}
}

func (w *world) action(i int, sev string) Request {
	return Request{
		Kind: KindAction, Severity: sev, Requester: w.id(i),
		Action: &Action{Type: "rotate-tls", ParametersDigest: w.params, Target: "edge-1"},
	}
}

func (w *world) approve(i int, req *evidence.Envelope) *evidence.Envelope {
	w.t.Helper()
	return w.approveID(i, req, w.id(i), w.digest)
}

func (w *world) approveID(i int, req *evidence.Envelope, id Identity, trustDigest string) *evidence.Envelope {
	w.t.Helper()
	st, err := NewApproval(Approval{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   trustDigest,
		Approver:      id,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := SignStatement(w.people[i].signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) revoke(i int, req *evidence.Envelope) *evidence.Envelope {
	w.t.Helper()
	st, err := NewRevocation(Revocation{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   w.digest,
		Approver:      w.id(i),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := SignStatement(w.people[i].signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) revokeTrust(i int, req *evidence.Envelope, trustDigest string) *evidence.Envelope {
	w.t.Helper()
	st, err := NewRevocation(Revocation{
		RequestDigest: evidence.DigestOf(req.Payload),
		TrustDigest:   trustDigest,
		Approver:      w.id(i),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := SignStatement(w.people[i].signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) consume(req *evidence.Envelope, params, trustDigest string) *evidence.Envelope {
	w.t.Helper()
	st, err := NewConsumption(Consumption{
		RequestDigest:    evidence.DigestOf(req.Payload),
		ParametersDigest: params,
		TrustDigest:      trustDigest,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := evidence.Sign(w.log, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) in(when time.Time, findings []FindingRef, req, appr, rev, cons []*evidence.Envelope) Input {
	return Input{
		Trust: w.doc, TrustDigest: w.digest, Time: when, Log: w.ver,
		Findings: findings, Requests: req, Approvals: appr, Revocations: rev, Consumptions: cons,
	}
}

func (w *world) finding(sev, deadline string) FindingRef {
	return FindingRef{Fingerprint: w.fp, Severity: sev, Deadline: deadline}
}

func at(t *testing.T, day string, hour, min int) time.Time {
	t.Helper()
	d, err := time.Parse("2006-01-02", day)
	if err != nil {
		t.Fatal(err)
	}
	return d.Add(time.Duration(hour)*time.Hour + time.Duration(min)*time.Minute)
}

func mustStatus(t *testing.T, in Input, want Status) Outcome {
	t.Helper()
	out, err := Evaluate(in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("outcomes %d", len(out))
	}
	if out[0].Status != want {
		t.Fatalf("status %s, want %s (sev %s current %s approvers %d)", out[0].Status, want, out[0].Severity, out[0].CurrentSeverity, len(out[0].Approvers))
	}
	return out[0]
}

func mustErr(t *testing.T, in Input, want error) {
	t.Helper()
	_, err := Evaluate(in)
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func cloneEnv(e *evidence.Envelope) *evidence.Envelope {
	c := &evidence.Envelope{PayloadType: e.PayloadType, Payload: bytes.Clone(e.Payload)}
	for _, s := range e.Signatures {
		c.Signatures = append(c.Signatures, evidence.Signature{KeyID: s.KeyID, Sig: bytes.Clone(s.Sig)})
	}
	return c
}

func TestEvaluate(t *testing.T) {
	w := newWorld(t)
	inside := at(t, "2026-02-15", 12, 0)
	onExpires := at(t, "2026-03-01", 23, 59)
	after := at(t, "2026-03-02", 0, 0)

	t.Run("signature order", func(t *testing.T) {
		env := w.signReq(cara, w.risk(cara, w.fp, "low"))
		if env.PayloadType != evidence.PayloadType || len(env.Signatures) != 2 {
			t.Fatalf("shape %+v", env)
		}
		if env.Signatures[0].KeyID != w.people[cara].signer.Ed25519KeyID() || env.Signatures[1].KeyID != w.people[cara].signer.MLDSAKeyID() {
			t.Fatal("signature order")
		}
	})

	t.Run("01 critical accepted on expires", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		a1 := w.approve(alice, req)
		a2 := w.approve(bob, req)
		got := mustStatus(t, w.in(onExpires, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{a1, a2}, nil, nil), StatusAccepted)
		if got.Kind != KindRiskAcceptance || got.Fingerprint != w.fp || got.Severity != "critical" || got.CurrentSeverity != "critical" {
			t.Fatalf("%+v", got)
		}
		if got.Requester != w.id(cara) || got.Expires != "2026-03-01" || got.Revoker != nil || len(got.Approvers) != 2 {
			t.Fatalf("%+v", got)
		}
		if got.Approvers[0] != w.id(alice) || got.Approvers[1] != w.id(bob) {
			t.Fatalf("approvers %+v", got.Approvers)
		}
		if got.RequestDigest != evidence.DigestOf(req.Payload) {
			t.Fatal("request digest")
		}
	})

	t.Run("02 one critical approver", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(alice, req)}, nil, nil), StatusInsufficient)
		if len(got.Approvers) != 1 {
			t.Fatalf("approvers %d", len(got.Approvers))
		}
	})

	t.Run("03 high one approver on issued", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "high"))
		got := mustStatus(t, w.in(at(t, "2026-01-01", 0, 0), []FindingRef{w.finding("high", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(dave, req)}, nil, nil), StatusAccepted)
		if len(got.Approvers) != 1 || got.Approvers[0] != w.id(dave) {
			t.Fatalf("%+v", got.Approvers)
		}
	})

	t.Run("04 requester approves", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "medium"))
		self := w.approve(cara, req)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{self}, nil, nil), StatusInsufficient)
		if len(got.Approvers) != 0 {
			t.Fatalf("requester counted %+v", got.Approvers)
		}
	})

	t.Run("04 self approval does not drop acceptance", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{
			w.approve(alice, req), w.approve(bob, req), w.approve(cara, req),
		}, nil, nil), StatusAccepted)
		if len(got.Approvers) != 2 || got.Approvers[0] != w.id(alice) || got.Approvers[1] != w.id(bob) {
			t.Fatalf("approvers %+v", got.Approvers)
		}
	})

	t.Run("04 sibling survives self approval", func(t *testing.T) {
		fp2 := evidence.DigestOf([]byte("finding-b"))
		high := w.signReq(alice, w.risk(alice, w.fp, "high"))
		med := w.signReq(cara, w.risk(cara, fp2, "medium"))
		out, err := Evaluate(w.in(inside, []FindingRef{
			w.finding("high", ""), {Fingerprint: fp2, Severity: "medium"},
		}, []*evidence.Envelope{high, med}, []*evidence.Envelope{w.approve(dave, high), w.approve(cara, med)}, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 2 || out[0].Status != StatusAccepted || out[1].Status != StatusInsufficient {
			t.Fatalf("%+v", out)
		}
		if len(out[0].Approvers) != 1 || out[0].Approvers[0] != w.id(dave) || len(out[1].Approvers) != 0 {
			t.Fatalf("approvers %+v %+v", out[0].Approvers, out[1].Approvers)
		}
	})

	t.Run("05 different id with requester key", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "medium"))
		bad := w.approveID(cara, req, w.id(dave), w.digest)
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{bad}, nil, nil), ErrBadSignature)
	})

	t.Run("06 medium cannot cover high", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "high"))
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("high", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(cara, req)}, nil, nil), StatusInsufficient)
		if len(got.Approvers) != 0 {
			t.Fatalf("counted %+v", got.Approvers)
		}
	})

	t.Run("07 severity upgrade", func(t *testing.T) {
		r := w.risk(cara, w.fp, "medium")
		req := w.signReq(cara, r)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(alice, req)}, nil, nil), StatusInsufficient)
		if got.Severity != "medium" || got.CurrentSeverity != "critical" || len(got.Approvers) != 1 {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("08 expires boundary", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		ap := []*evidence.Envelope{w.approve(cara, req)}
		findings := []FindingRef{w.finding("medium", "")}
		got := mustStatus(t, w.in(onExpires, findings, []*evidence.Envelope{req}, ap, nil, nil), StatusAccepted)
		if got.CurrentSeverity != "medium" {
			t.Fatal(got.CurrentSeverity)
		}
		mustStatus(t, w.in(after, findings, []*evidence.Envelope{req}, ap, nil, nil), StatusExpired)
		zone := time.Date(2026, 3, 1, 20, 0, 0, 0, time.FixedZone("UTC-5", -5*3600))
		mustStatus(t, w.in(zone, findings, []*evidence.Envelope{req}, ap, nil, nil), StatusExpired)
	})

	t.Run("09 no time", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		ap := []*evidence.Envelope{w.approve(cara, req)}
		findings := []FindingRef{w.finding("medium", "")}
		got := mustStatus(t, w.in(time.Time{}, findings, []*evidence.Envelope{req}, ap, nil, nil), StatusNoTime)
		if got.Revoker != nil {
			t.Fatal("revoker set without a revocation")
		}
		rev := w.revoke(cara, req)
		got = mustStatus(t, w.in(time.Time{}, findings, []*evidence.Envelope{req}, ap, []*evidence.Envelope{rev}, nil), StatusNoTime)
		if got.Revoker != nil {
			t.Fatal("no-time is decided before revocation")
		}
	})

	t.Run("10 not yet", func(t *testing.T) {
		r := w.risk(alice, w.fp, "medium")
		r.Issued, r.Expires = "2026-06-02", "2026-06-20"
		req := w.signReq(alice, r)
		mustStatus(t, w.in(at(t, "2026-06-01", 15, 0), []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(cara, req)}, nil, nil), StatusNotYet)
	})

	t.Run("11 revoked", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		rev := w.revoke(cara, req)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, nil, []*evidence.Envelope{rev}, nil), StatusRevoked)
		if got.Status == StatusAccepted || got.Revoker == nil || *got.Revoker != w.id(cara) {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("11 revocation precedes expiry", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		rev := w.revoke(bob, req)
		mustStatus(t, w.in(after, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, nil, []*evidence.Envelope{rev}, nil), StatusRevoked)
	})

	t.Run("12 revoker too weak", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "high"))
		rev := w.revoke(cara, req)
		ap := w.approve(dave, req)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("high", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, []*evidence.Envelope{rev}, nil), StatusAccepted)
		if got.Revoker != nil || len(got.Approvers) != 1 || got.Approvers[0] != w.id(dave) {
			t.Fatalf("%+v", got)
		}
		got = mustStatus(t, w.in(inside, []FindingRef{w.finding("high", "")}, []*evidence.Envelope{req}, nil, []*evidence.Envelope{rev}, nil), StatusInsufficient)
		if got.Revoker != nil {
			t.Fatalf("weak revocation applied: %+v", got)
		}
	})

	t.Run("12 weak revocation does not drop sibling", func(t *testing.T) {
		fp2 := evidence.DigestOf([]byte("finding-d"))
		med := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		high := w.signReq(bob, w.risk(bob, fp2, "high"))
		out, err := Evaluate(w.in(inside, []FindingRef{
			w.finding("medium", ""), {Fingerprint: fp2, Severity: "high"},
		}, []*evidence.Envelope{med, high}, []*evidence.Envelope{w.approve(cara, med)}, []*evidence.Envelope{w.revoke(cara, high)}, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 2 || out[0].Status != StatusAccepted || out[1].Status != StatusInsufficient || out[1].Revoker != nil {
			t.Fatalf("%+v", out)
		}
	})

	t.Run("13 requester revokes", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		rev := w.revoke(cara, req)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, nil, []*evidence.Envelope{rev}, nil), StatusRevoked)
		if got.Revoker == nil || *got.Revoker != w.id(cara) {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("14 consumed", func(t *testing.T) {
		req := w.signReq(cara, w.action(cara, "high"))
		ap := w.approve(dave, req)
		cons := w.consume(req, w.params, w.digest)
		got := mustStatus(t, w.in(inside, nil, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, []*evidence.Envelope{cons}), StatusConsumed)
		if got.Kind != KindAction || got.Revoker != nil || got.CurrentSeverity != "high" || len(got.Approvers) != 1 {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("15 two consumptions", func(t *testing.T) {
		req := w.signReq(cara, w.action(cara, "high"))
		ap := w.approve(dave, req)
		c1 := w.consume(req, w.params, w.digest)
		c2 := w.consume(req, w.params, w.digest)
		b1, err := c1.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		b2, err := c2.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(b1, b2) {
			t.Fatal("expected distinct consumption envelopes")
		}
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, []*evidence.Envelope{c1, c2}), ErrTwoConsumptions)
	})

	t.Run("16 same consumption twice", func(t *testing.T) {
		req := w.signReq(cara, w.action(cara, "high"))
		ap := w.approve(dave, req)
		cons := w.consume(req, w.params, w.digest)
		mustStatus(t, w.in(inside, nil, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, []*evidence.Envelope{cons, cons}), StatusConsumed)
	})

	t.Run("17 consumption of risk", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "medium"))
		ap := w.approve(alice, req)
		cons := w.consume(req, w.params, w.digest)
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, []*evidence.Envelope{cons}), ErrConsumptionKind)
	})

	t.Run("18 parameters differ", func(t *testing.T) {
		req := w.signReq(cara, w.action(cara, "high"))
		ap := w.approve(dave, req)
		cons := w.consume(req, evidence.DigestOf([]byte("other-params")), w.digest)
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, []*evidence.Envelope{cons}), ErrParameters)
	})

	t.Run("19 trust mismatch", func(t *testing.T) {
		r := w.risk(cara, w.fp, "low")
		r.TrustDigest = w.other
		req := w.signReq(cara, r)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{req}, nil, nil, nil), ErrTrustMismatch)
		req = w.signReq(cara, w.risk(cara, w.fp, "low"))
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approveID(alice, req, w.id(alice), w.other)}, nil, nil), ErrTrustMismatch)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{req}, nil, []*evidence.Envelope{w.revokeTrust(alice, req, w.other)}, nil), ErrTrustMismatch)
		act := w.signReq(cara, w.action(cara, "low"))
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{w.consume(act, w.params, w.other)}), ErrTrustMismatch)
	})

	t.Run("20 flipped signature", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		ap := cloneEnv(w.approve(cara, req))
		ap.Signatures[0].Sig[0] ^= 0x01
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, nil), ErrBadSignature)
		ap = cloneEnv(w.approve(cara, req))
		ap.Signatures[1].Sig[len(ap.Signatures[1].Sig)-1] ^= 0x01
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, nil, nil), ErrBadSignature)
		short := cloneEnv(w.approve(cara, req))
		short.Signatures[0].Sig = short.Signatures[0].Sig[:10]
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{short}, nil, nil), ErrBadSignature)
		short = cloneEnv(w.approve(cara, req))
		short.Signatures[1].Sig = []byte{1, 2, 3}
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{short}, nil, nil), ErrBadSignature)
	})

	t.Run("21 window", func(t *testing.T) {
		issued, expires := "2026-01-01", "2026-04-02"
		a, err := time.Parse("2006-01-02", issued)
		if err != nil {
			t.Fatal(err)
		}
		b, err := time.Parse("2006-01-02", expires)
		if err != nil {
			t.Fatal(err)
		}
		if int(b.Sub(a)/(24*time.Hour)) != 91 {
			t.Fatalf("fixture days %d", int(b.Sub(a)/(24*time.Hour)))
		}
		r := w.risk(alice, w.fp, "medium")
		r.Issued, r.Expires = issued, expires
		req := w.signReq(alice, r)
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(cara, req)}, nil, nil), ErrWindow)
		ok := w.risk(alice, w.fp, "medium")
		ok.Issued, ok.Expires = "2026-01-01", "2026-04-01"
		req = w.signReq(alice, ok)
		mustStatus(t, w.in(at(t, "2026-04-01", 12, 0), []FindingRef{w.finding("medium", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{w.approve(cara, req)}, nil, nil), StatusAccepted)
	})

	t.Run("22 deadline", func(t *testing.T) {
		req := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		ap := []*evidence.Envelope{w.approve(cara, req)}
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "2026-02-01")}, []*evidence.Envelope{req}, ap, nil, nil), ErrDeadline)
		loose := map[string]any{
			"version": VersionRequest, "kind": KindRiskAcceptance, "fingerprint": w.fp,
			"severity": "medium", "deadline": "2026-02-01", "issued": "2026-01-01", "expires": "2026-03-01",
			"reason": "bounded acceptance", "trustDigest": w.digest, "requester": w.id(alice),
		}
		env := w.signPred(alice, PredicateRequest, subjectRequest, loose)
		mustErr(t, w.in(inside, []FindingRef{w.finding("medium", "2026-06-01")}, []*evidence.Envelope{env}, nil, nil, nil), ErrDeadline)
	})

	t.Run("23 unmatched", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		ap := []*evidence.Envelope{w.approve(alice, req), w.approve(bob, req)}
		got := mustStatus(t, w.in(onExpires, nil, []*evidence.Envelope{req}, ap, nil, nil), StatusUnmatched)
		if got.CurrentSeverity != "" || len(got.Approvers) != 0 || got.Revoker != nil {
			t.Fatalf("%+v", got)
		}
		rev := w.revoke(alice, req)
		got = mustStatus(t, w.in(inside, []FindingRef{{Fingerprint: evidence.DigestOf([]byte("other")), Severity: "low"}}, []*evidence.Envelope{req}, ap, []*evidence.Envelope{rev}, nil), StatusUnmatched)
		if got.Revoker != nil {
			t.Fatal("unmatched does not apply revocation")
		}
	})

	t.Run("24 duplicate approval counts once", func(t *testing.T) {
		req := w.signReq(cara, w.risk(cara, w.fp, "critical"))
		ap := w.approve(alice, req)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("critical", "")}, []*evidence.Envelope{req}, []*evidence.Envelope{ap, ap}, nil, nil), StatusInsufficient)
		if len(got.Approvers) != 1 {
			t.Fatalf("approvers %d", len(got.Approvers))
		}
	})

	t.Run("25 consumed and revoked", func(t *testing.T) {
		req := w.signReq(cara, w.action(cara, "high"))
		ap := w.approve(dave, req)
		rev := w.revoke(alice, req)
		cons := w.consume(req, w.params, w.digest)
		got := mustStatus(t, w.in(inside, nil, []*evidence.Envelope{req}, []*evidence.Envelope{ap}, []*evidence.Envelope{rev}, []*evidence.Envelope{cons}), StatusConsumed)
		if got.Revoker == nil || *got.Revoker != w.id(alice) {
			t.Fatalf("%+v", got)
		}
	})
}

func TestEvaluateRejects(t *testing.T) {
	w := newWorld(t)
	inside := at(t, "2026-02-15", 12, 0)
	req := w.signReq(cara, w.risk(cara, w.fp, "medium"))
	ap := w.approve(alice, req)
	base := []FindingRef{w.finding("medium", "")}

	t.Run("nil trust", func(t *testing.T) {
		in := w.in(inside, base, []*evidence.Envelope{req}, nil, nil, nil)
		in.Trust = nil
		mustErr(t, in, ErrMalformed)
	})
	t.Run("bad trust digest", func(t *testing.T) {
		for _, d := range []string{"", "sha256:abcd", "sha256:" + strings.Repeat("AB", 32)} {
			in := w.in(inside, base, []*evidence.Envelope{req}, nil, nil, nil)
			in.TrustDigest = d
			mustErr(t, in, ErrMalformed)
		}
	})
	t.Run("duplicate finding", func(t *testing.T) {
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", ""), w.finding("high", "")}, []*evidence.Envelope{req}, nil, nil, nil), ErrMalformed)
	})
	t.Run("bad finding severity", func(t *testing.T) {
		mustErr(t, w.in(inside, []FindingRef{{Fingerprint: w.fp, Severity: "huge"}}, []*evidence.Envelope{req}, nil, nil, nil), ErrMalformed)
	})
	t.Run("bad finding deadline", func(t *testing.T) {
		mustErr(t, w.in(inside, []FindingRef{{Fingerprint: w.fp, Severity: "low", Deadline: "2026-02-31"}}, []*evidence.Envelope{req}, nil, nil, nil), ErrMalformed)
	})
	t.Run("signature count", func(t *testing.T) {
		for _, n := range []int{0, 1} {
			e := cloneEnv(ap)
			e.Signatures = e.Signatures[:n]
			mustErr(t, w.in(inside, base, []*evidence.Envelope{req}, []*evidence.Envelope{e}, nil, nil), ErrBadSignature)
		}
		e := cloneEnv(ap)
		e.Signatures = append(e.Signatures, evidence.Signature{KeyID: "ed25519:" + strings.Repeat("0", 32), Sig: []byte{1}})
		mustErr(t, w.in(inside, base, []*evidence.Envelope{req}, []*evidence.Envelope{e}, nil, nil), ErrBadSignature)
	})
	t.Run("mixed keys", func(t *testing.T) {
		e := cloneEnv(ap)
		e.Signatures[1].KeyID = w.people[bob].signer.MLDSAKeyID()
		mustErr(t, w.in(inside, base, []*evidence.Envelope{req}, []*evidence.Envelope{e}, nil, nil), ErrBadSignature)
	})
	t.Run("stranger", func(t *testing.T) {
		r := w.risk(alice, w.fp, "low")
		r.TrustDigest, r.Issued, r.Expires, r.Reason = w.digest, "2026-01-01", "2026-03-01", "bounded acceptance"
		st, err := NewRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		env, err := SignStatement(newApprover(t), st)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrBadSignature)
	})
	t.Run("requester mismatch", func(t *testing.T) {
		r := w.risk(bob, w.fp, "low")
		r.TrustDigest, r.Issued, r.Expires, r.Reason = w.digest, "2026-01-01", "2026-03-01", "bounded acceptance"
		st, err := NewRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		env, err := SignStatement(w.people[alice].signer, st)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrBadSignature)
	})
	t.Run("weak signature still errors", func(t *testing.T) {
		high := w.signReq(alice, w.risk(alice, w.fp, "high"))
		bad := cloneEnv(w.approve(cara, high))
		bad.Signatures[0].Sig[0] ^= 0x01
		mustErr(t, w.in(inside, []FindingRef{w.finding("high", "")}, []*evidence.Envelope{high}, []*evidence.Envelope{bad}, nil, nil), ErrBadSignature)
	})
	t.Run("nil envelope", func(t *testing.T) {
		mustErr(t, w.in(inside, base, []*evidence.Envelope{nil}, nil, nil, nil), ErrMalformed)
	})
	t.Run("wrong payload type", func(t *testing.T) {
		e := cloneEnv(req)
		e.PayloadType = "application/json"
		mustErr(t, w.in(inside, base, []*evidence.Envelope{e}, nil, nil, nil), ErrMalformed)
	})
	t.Run("empty payload", func(t *testing.T) {
		e := &evidence.Envelope{PayloadType: evidence.PayloadType, Signatures: make([]evidence.Signature, 2)}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{e}, nil, nil, nil), ErrMalformed)
	})
	t.Run("huge payload", func(t *testing.T) {
		e := &evidence.Envelope{PayloadType: evidence.PayloadType, Payload: make([]byte, 1<<20+1), Signatures: make([]evidence.Signature, 2)}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{e}, nil, nil, nil), ErrMalformed)
	})
	t.Run("not json", func(t *testing.T) {
		env, err := w.people[alice].signer.SignDSSE(evidence.PayloadType, []byte("{"))
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
	})
	t.Run("wrong predicate", func(t *testing.T) {
		mustErr(t, w.in(inside, base, []*evidence.Envelope{ap}, nil, nil, nil), ErrMalformed)
	})
	t.Run("unknown member", func(t *testing.T) {
		pred := map[string]any{
			"version": VersionRequest, "kind": KindRiskAcceptance, "fingerprint": w.fp,
			"severity": "low", "issued": "2026-01-01", "expires": "2026-02-01",
			"reason": "bounded acceptance", "trustDigest": w.digest, "requester": w.id(alice),
			"extra": true,
		}
		env := w.signPred(alice, PredicateRequest, subjectRequest, pred)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
	})
	t.Run("bad version", func(t *testing.T) {
		pred := map[string]any{
			"version": "nope", "kind": KindRiskAcceptance, "fingerprint": w.fp,
			"severity": "low", "issued": "2026-01-01", "expires": "2026-02-01",
			"reason": "bounded acceptance", "trustDigest": w.digest, "requester": w.id(alice),
		}
		env := w.signPred(alice, PredicateRequest, subjectRequest, pred)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
	})
	t.Run("expires before issued", func(t *testing.T) {
		pred := map[string]any{
			"version": VersionRequest, "kind": KindRiskAcceptance, "fingerprint": w.fp,
			"severity": "low", "issued": "2026-05-01", "expires": "2026-04-01",
			"reason": "bounded acceptance", "trustDigest": w.digest, "requester": w.id(alice),
		}
		env := w.signPred(alice, PredicateRequest, subjectRequest, pred)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
	})
	t.Run("duplicate predicate member", func(t *testing.T) {
		env := w.signPayload(alice, duplicateRequest(t, w))
		_, err := Evaluate(w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil))
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("subject digest", func(t *testing.T) {
		r := w.risk(alice, w.fp, "low")
		r.TrustDigest = w.digest
		r.Issued, r.Expires, r.Reason = "2026-01-01", "2026-02-01", "bounded acceptance"
		env := w.signSubject(alice, PredicateRequest, "approval-request", strings.Repeat("ab", 32), r)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
		env = w.signSubject(alice, PredicateRequest, "other", "", r)
		mustErr(t, w.in(inside, []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, nil, nil, nil), ErrMalformed)
	})
	t.Run("replay", func(t *testing.T) {
		r := w.signReq(cara, w.risk(cara, w.fp, "medium"))
		a1 := w.approve(alice, r)
		a2 := w.approve(alice, r)
		b1, err := a1.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		b2, err := a2.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(b1, b2) {
			t.Fatal("expected distinct approval envelopes")
		}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{r}, []*evidence.Envelope{a1, a2}, nil, nil), ErrReplay)
	})
	t.Run("same approver two requests", func(t *testing.T) {
		fp2 := evidence.DigestOf([]byte("finding-b"))
		r1 := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		r2 := w.signReq(alice, w.risk(alice, fp2, "medium"))
		out, err := Evaluate(w.in(inside, []FindingRef{w.finding("medium", ""), {Fingerprint: fp2, Severity: "medium"}}, []*evidence.Envelope{r1, r2}, []*evidence.Envelope{w.approve(cara, r1), w.approve(cara, r2)}, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 2 || out[0].Status != StatusAccepted || out[1].Status != StatusAccepted {
			t.Fatalf("%+v", out)
		}
		if out[0].RequestDigest == out[1].RequestDigest {
			t.Fatal("digests collided")
		}
	})
	t.Run("unknown request", func(t *testing.T) {
		st, err := NewApproval(Approval{RequestDigest: w.other, TrustDigest: w.digest, Approver: w.id(alice)})
		if err != nil {
			t.Fatal(err)
		}
		env, err := SignStatement(w.people[alice].signer, st)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{req}, []*evidence.Envelope{env}, nil, nil), ErrMalformed)
		rst, err := NewRevocation(Revocation{RequestDigest: w.other, TrustDigest: w.digest, Approver: w.id(alice)})
		if err != nil {
			t.Fatal(err)
		}
		renv, err := SignStatement(w.people[alice].signer, rst)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, base, []*evidence.Envelope{req}, nil, []*evidence.Envelope{renv}, nil), ErrMalformed)
		cst, err := NewConsumption(Consumption{RequestDigest: w.other, ParametersDigest: w.params, TrustDigest: w.digest})
		if err != nil {
			t.Fatal(err)
		}
		cenv, err := evidence.Sign(w.log, cst)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{req}, nil, nil, []*evidence.Envelope{cenv}), ErrMalformed)
	})
	t.Run("nil log", func(t *testing.T) {
		act := w.signReq(cara, w.action(cara, "high"))
		cons := w.consume(act, w.params, w.digest)
		in := w.in(inside, nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{cons})
		in.Log = nil
		mustErr(t, in, ErrMalformed)
	})
	t.Run("consumption signed by approver", func(t *testing.T) {
		act := w.signReq(cara, w.action(cara, "high"))
		st, err := NewConsumption(Consumption{RequestDigest: evidence.DigestOf(act.Payload), ParametersDigest: w.params, TrustDigest: w.digest})
		if err != nil {
			t.Fatal(err)
		}
		env, err := SignStatement(w.people[dave].signer, st)
		if err != nil {
			t.Fatal(err)
		}
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{env}), ErrBadSignature)
	})
	t.Run("unapproved consumption", func(t *testing.T) {
		act := w.signReq(cara, w.action(cara, "high"))
		cons := w.consume(act, w.params, w.digest)
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{act}, nil, nil, []*evidence.Envelope{cons}), ErrUnapprovedConsumption)
		mustErr(t, w.in(time.Time{}, nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{cons}), ErrUnapprovedConsumption)
		mustErr(t, w.in(at(t, "2026-03-02", 0, 0), nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{cons}), ErrUnapprovedConsumption)
		early := w.action(cara, "high")
		early.Issued, early.Expires = "2026-06-02", "2026-06-20"
		act = w.signReq(cara, early)
		cons = w.consume(act, w.params, w.digest)
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{act}, []*evidence.Envelope{w.approve(dave, act)}, nil, []*evidence.Envelope{cons}), ErrUnapprovedConsumption)
		crit := w.signReq(cara, w.action(cara, "critical"))
		cons = w.consume(crit, w.params, w.digest)
		mustErr(t, w.in(inside, nil, []*evidence.Envelope{crit}, []*evidence.Envelope{w.approve(alice, crit)}, nil, []*evidence.Envelope{cons}), ErrUnapprovedConsumption)
	})
	t.Run("zero day window", func(t *testing.T) {
		r := w.risk(alice, w.fp, "low")
		r.Issued, r.Expires = "2026-02-15", "2026-02-15"
		env := w.signReq(alice, r)
		mustStatus(t, w.in(at(t, "2026-02-15", 8, 0), []FindingRef{w.finding("low", "")}, []*evidence.Envelope{env}, []*evidence.Envelope{w.approve(cara, env)}, nil, nil), StatusAccepted)
	})
	t.Run("second revocation", func(t *testing.T) {
		r := w.signReq(cara, w.risk(cara, w.fp, "high"))
		rev1 := w.revoke(dave, r)
		rev2 := w.revoke(alice, r)
		got := mustStatus(t, w.in(inside, []FindingRef{w.finding("high", "")}, []*evidence.Envelope{r}, nil, []*evidence.Envelope{rev1, rev2, rev1}, nil), StatusRevoked)
		if got.Revoker == nil || *got.Revoker != w.id(dave) {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("unmatched weak revoker", func(t *testing.T) {
		r := w.signReq(alice, w.risk(alice, w.fp, "critical"))
		got := mustStatus(t, w.in(inside, nil, []*evidence.Envelope{r}, nil, []*evidence.Envelope{w.revoke(cara, r)}, nil), StatusUnmatched)
		if got.Revoker != nil {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("outcome order", func(t *testing.T) {
		fp2 := evidence.DigestOf([]byte("finding-c"))
		r1 := w.signReq(alice, w.risk(alice, w.fp, "medium"))
		r2 := w.signReq(alice, w.risk(alice, fp2, "medium"))
		out, err := Evaluate(w.in(inside, []FindingRef{w.finding("medium", ""), {Fingerprint: fp2, Severity: "medium"}}, []*evidence.Envelope{r1, r2}, []*evidence.Envelope{w.approve(cara, r1)}, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		if out[0].Status != StatusAccepted || out[1].Status != StatusInsufficient {
			t.Fatalf("%s %s", out[0].Status, out[1].Status)
		}
	})
}

func (w *world) signPred(i int, predType, subject string, pred any) *evidence.Envelope {
	w.t.Helper()
	raw, err := json.Marshal(pred, json.Deterministic(true))
	if err != nil {
		w.t.Fatal(err)
	}
	return w.signSubject(i, predType, subject, digestHex(raw), pred)
}

func (w *world) signSubject(i int, predType, subject, hexDigest string, pred any) *evidence.Envelope {
	w.t.Helper()
	if hexDigest == "" {
		raw, err := json.Marshal(pred, json.Deterministic(true))
		if err != nil {
			w.t.Fatal(err)
		}
		hexDigest = digestHex(raw)
	}
	st, err := evidence.NewStatement(predType, []evidence.Subject{{
		Name:   subject,
		Digest: map[string]string{"sha256": hexDigest},
	}}, pred)
	if err != nil {
		w.t.Fatal(err)
	}
	env, err := SignStatement(w.people[i].signer, st)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *world) signPayload(i int, payload []byte) *evidence.Envelope {
	w.t.Helper()
	env, err := w.people[i].signer.SignDSSE(evidence.PayloadType, payload)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func duplicateRequest(t *testing.T, w *world) []byte {
	t.Helper()
	pred := `{"fingerprint":"` + w.fp + `","fingerprint":"` + w.fp + `"}`
	payload := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicate":%s,"predicateType":%q,"subject":[{"digest":{"sha256":%q},"name":"approval-request"}]}`,
		pred, PredicateRequest, digestHex([]byte(pred)))
	return []byte(payload)
}

func TestDuplicateRequestCountsOnce(t *testing.T) {
	w := newWorld(t)
	req := w.signReq(0, w.risk(0, w.fp, "high"))
	ap := w.approve(1, req)
	in := w.in(at(t, "2026-02-01", 12, 0), []FindingRef{w.finding("high", "")}, []*evidence.Envelope{req, req}, []*evidence.Envelope{ap}, nil, nil)
	out := mustStatus(t, in, StatusAccepted)
	if len(out.Approvers) != 1 {
		t.Fatalf("approvers %d", len(out.Approvers))
	}
	other := w.signReq(0, w.risk(0, w.other, "high"))
	// A second, different request is a different digest and is allowed.
	in.Requests = []*evidence.Envelope{req, other}
	in.Findings = []FindingRef{w.finding("high", ""), {Fingerprint: w.other, Severity: "high"}}
	got, err := Evaluate(in)
	if err != nil || len(got) != 2 {
		t.Fatalf("two requests: %v %d", err, len(got))
	}
	// ML-DSA is randomized: the same payload signed again is a different
	// envelope with the same digest, and must not count as a second request.
	again, err := w.people[0].signer.SignDSSE(evidence.PayloadType, req.Payload)
	if err != nil {
		t.Fatal(err)
	}
	in.Requests = []*evidence.Envelope{req, again}
	in.Findings = []FindingRef{w.finding("high", "")}
	mustErr(t, in, ErrReplay)
}

func TestRememberKey(t *testing.T) {
	m := map[string]Identity{}
	a := Identity{ID: "a0", Issuer: "https://idp.example/a0", Subject: "sub-a0"}
	b := Identity{ID: "a1", Issuer: "https://idp.example/a1", Subject: "sub-a1"}
	if err := rememberKey(m, "ed25519:abc", a); err != nil {
		t.Fatal(err)
	}
	if err := rememberKey(m, "ed25519:abc", a); err != nil {
		t.Fatal(err)
	}
	if err := rememberKey(m, "ed25519:abc", b); !errors.Is(err, ErrReplay) {
		t.Fatalf("%v", err)
	}
	if err := rememberKey(m, "", a); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("%v", err)
	}
}
