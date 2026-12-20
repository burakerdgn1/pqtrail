package tlsscan

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestVerifyHybridOnlyServer(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	got, err := VerifyHybrid(context.Background(), allow(tg), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("checks %d", len(got))
	}
	h := got[0]
	if h.Location != tg.Location() {
		t.Errorf("location %q", h.Location)
	}
	if h.OfferedHybrid != "X25519MLKEM768" || h.NegotiatedHybrid != "X25519MLKEM768" || h.HybridStatus != "accepted" {
		t.Errorf("hybrid %+v", h)
	}
	if h.OfferedClassical != "x25519" || h.NegotiatedClassical != "" || h.ClassicalStatus != "refused" {
		t.Errorf("classical %+v", h)
	}
	if h.CertSignature == "" || h.CertSignature == h.NegotiatedHybrid {
		t.Errorf("certificate signature %q must be recorded separately from the group", h.CertSignature)
	}
	if h.HybridFinding != HybridFindingObserved {
		t.Errorf("finding %q", h.HybridFinding)
	}
	assertNoQuantumSafeConclusion(t, h)
	assertHybridSources(t, h)
}

func TestVerifyClassicalOnlyServerKeepsHybridFindingOpen(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	got, err := VerifyHybrid(context.Background(), allow(tg), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("checks %d", len(got))
	}
	h := got[0]
	if h.NegotiatedHybrid != "" || h.HybridStatus != "refused" {
		t.Errorf("hybrid %+v", h)
	}
	if h.NegotiatedClassical != "x25519" || h.ClassicalStatus != "accepted" {
		t.Errorf("classical %+v", h)
	}
	if h.CertSignature == "" || strings.Contains(strings.ToLower(h.CertSignature), "x25519") {
		t.Errorf("certificate signature %q mixed with the group", h.CertSignature)
	}
	if h.HybridFinding != HybridFindingOpen {
		t.Errorf("hybrid finding %q, want %q", h.HybridFinding, HybridFindingOpen)
	}
	assertNoQuantumSafeConclusion(t, h)
}

func TestScanWritesHybridGroupAndCertSignatureSeparately(t *testing.T) {
	hybrid, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	classical, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})

	hb, hraw := scan(t, allow(hybrid), testOptions())
	wantNames(t, hb, []string{"X25519MLKEM768", "X.509 ECDSA-SHA-256"}, []string{"X25519"})
	hp := properties(t, hraw)
	wantAll(t, hp, "hybridOffered=X25519MLKEM768", "hybridNegotiated=X25519MLKEM768", "hybridStatus=accepted",
		"classicalOffered=x25519", "classicalStatus=refused", "certSignature=", "hybridFinding="+HybridFindingObserved,
		"BSI TR-02102-1", "BSI TR-02102-2")
	if strings.Contains(hp, "certSignature=X25519MLKEM768") {
		t.Error("certificate signature written as the key-exchange group")
	}
	assertNoQuantumSafeText(t, string(hraw))

	cb, craw := scan(t, allow(classical), testOptions())
	wantNames(t, cb, []string{"X25519", "X.509 ECDSA-SHA-256"}, []string{"X25519MLKEM768"})
	cp := properties(t, craw)
	wantAll(t, cp, "hybridOffered=X25519MLKEM768", "hybridStatus=refused",
		"classicalNegotiated=x25519", "classicalStatus=accepted", "certSignature=", "hybridFinding="+HybridFindingOpen)
	assertNoQuantumSafeText(t, string(craw))
}

func TestVerifyHybridWithoutAllowlistContactsNothing(t *testing.T) {
	dials := 0
	o := testOptions()
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, net.ErrClosed
	}
	if _, err := VerifyHybrid(context.Background(), nil, o); err == nil {
		t.Fatal("accepted a missing allowlist")
	}
	if dials != 0 {
		t.Fatalf("dialed %d times", dials)
	}
}

func TestVerifyHybridRejectsTargetOutsideAllowlist(t *testing.T) {
	allowed, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	other, count := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	got, err := VerifyHybrid(context.Background(), allow(allowed), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Location != allowed.Location() {
		t.Fatalf("%+v", got)
	}
	if n := count.Load(); n != 0 {
		t.Errorf("contacted a target that is not on the allowlist (%d connections to %s)", n, other.Location())
	}
}

func TestVerifyHybridNameResolvesToInternalAddress(t *testing.T) {
	o := testOptions()
	o.Resolver = &countingResolver{ips: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	dials := 0
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, net.ErrClosed
	}
	got, err := VerifyHybrid(context.Background(), allow(Target{Host: "name.pqtrail.test", Port: 443}), o)
	if err != nil {
		t.Fatal(err)
	}
	if dials != 0 {
		t.Fatal("dialed a private address without allowPrivate")
	}
	if len(got) != 1 || got[0].HybridFinding != HybridFindingOpen || got[0].HybridStatus != "undetermined" {
		t.Fatalf("%+v", got)
	}
}

func TestVerifyHybridMetadataNeverReached(t *testing.T) {
	o := testOptions()
	o.Resolver = &countingResolver{ips: []netip.Addr{netip.MustParseAddr("169.254.169.254")}}
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed")
		return nil, net.ErrClosed
	}
	got, err := VerifyHybrid(context.Background(), allow(Target{Host: "meta.pqtrail.test", Port: 80, AllowPrivate: true}), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].HybridFinding != HybridFindingOpen {
		t.Fatalf("%+v", got)
	}
}

func TestVerifyHybridTimeoutKeepsFindingOpen(t *testing.T) {
	tg, _ := server(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 1)) })
	o := testOptions()
	o.HandshakeTimeout = 50 * time.Millisecond
	got, err := VerifyHybrid(context.Background(), allow(tg), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].HybridFinding != HybridFindingOpen || got[0].HybridStatus == "accepted" {
		t.Fatalf("%+v", got)
	}
	assertNoQuantumSafeConclusion(t, got[0])
}

func assertHybridSources(t *testing.T, h HybridCheck) {
	t.Helper()
	var docs []string
	for _, s := range h.Sources {
		docs = append(docs, s.Document+" "+s.Version+" "+s.Section)
		if s.Document == "" || s.Section == "" {
			t.Errorf("incomplete source %+v", s)
		}
	}
	text := strings.Join(docs, " | ")
	wantAll(t, text, "BSI TR-02102-1", "2026-01", "2.1", "BSI TR-02102-2", "3.1.3")
}

func assertNoQuantumSafeConclusion(t *testing.T, h HybridCheck) {
	t.Helper()
	assertNoQuantumSafeText(t, strings.Join([]string{
		h.Location, h.OfferedHybrid, h.NegotiatedHybrid, h.HybridStatus,
		h.OfferedClassical, h.NegotiatedClassical, h.ClassicalStatus,
		h.CertSignature, h.HybridFinding, h.Note,
	}, " "))
	for _, s := range h.Sources {
		assertNoQuantumSafeText(t, s.Document+" "+s.Section+" "+s.Note)
	}
}

func assertNoQuantumSafeText(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, banned := range []string{"quantum-safe", "quantum safe", "kuantum güvenli", "kuantum guvenli"} {
		if strings.Contains(lower, banned) {
			t.Errorf("wrote %q as a conclusion in %q", banned, text)
		}
	}
}
