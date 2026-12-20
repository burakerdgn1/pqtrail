package tlsscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

func properties(t *testing.T, raw []byte) string {
	t.Helper()
	b, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(b.Metadata.Extra["properties"])
}

func wantAll(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("missing %q in %s", p, text)
		}
	}
}

func wantNames(t *testing.T, b *cbom.BOM, present, absent []string) {
	t.Helper()
	got := names(b)
	for _, n := range present {
		if !got[n] {
			t.Errorf("missing component %q in %v", n, got)
		}
	}
	for _, n := range absent {
		if got[n] {
			t.Errorf("unexpected component %q", n)
		}
	}
}

func TestPostQuantumServer(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	b, raw := scan(t, allow(tg), testOptions())
	wantNames(t, b, []string{"TLS 1.3", "X25519MLKEM768", "SHA-256", "X.509 ECDSA-SHA-256", "ECDSA-P-256"},
		[]string{"TLS 1.2", "X25519", "ECDH-P-256"})
	p := properties(t, raw)
	wantAll(t, p, "test server of this process", "version=1.2", "state=complete", "ip=127.0.0.1", "groups=")
	for _, c := range b.Components {
		if v := c.Prop(cbom.PropSource); v != sourceTLS {
			t.Errorf("%s: source %q", c.Name, v)
		}
	}
	if bytes.Contains(raw, []byte("PRIVATE")) {
		t.Error("private key material in output")
	}

	// The same server gives the same bytes.
	_, again := scan(t, allow(tg), testOptions())
	if !bytes.Equal(raw, again) {
		t.Error("output differs between two scans")
	}
}

func TestClassicalGroupsOnly(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP384}})
	b, _ := scan(t, allow(tg), testOptions())
	wantNames(t, b, []string{"TLS 1.3", "X25519", "ECDH-P-384"}, []string{"X25519MLKEM768", "ECDH-P-256"})
}

func TestTLS12Suites(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	})
	b, raw := scan(t, allow(tg), testOptions())
	wantNames(t, b, []string{"TLS 1.2", "AES-128-GCM", "AES-256-CBC", "HMAC-SHA-1", "ECDH-P-256", "X25519"},
		[]string{"TLS 1.3", "AES-256-GCM", "ECDH-P-384", "X25519MLKEM768"})
	wantAll(t, properties(t, raw), "version=1.3")
	text := string(raw)
	wantAll(t, text, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA")
}

func TestOldVersion(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}) // #nosec G402 -- the server under test
	b, _ := scan(t, allow(tg), testOptions())
	wantNames(t, b, []string{"TLS 1.0"}, []string{"TLS 1.2", "TLS 1.3"})
}

func TestClientCertificateRequired(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert})
	b, raw := scan(t, allow(tg), testOptions())
	wantNames(t, b, []string{"TLS 1.3", "X.509 ECDSA-SHA-256"}, nil)
	wantAll(t, properties(t, raw), "clientCertificate=requested")
}

func TestNotTLS(t *testing.T) {
	tg, _ := server(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1024))
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})
	b, raw := scan(t, allow(tg), testOptions())
	if len(b.Components) != 0 {
		t.Fatalf("components %v", names(b))
	}
	wantAll(t, properties(t, raw), "state=notTLS", "reason=notTLS", "pqtrail:tls.skipped.path")
}

func TestClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg := target(t, l.Addr())
	_ = l.Close()
	_, raw := scan(t, allow(tg), testOptions())
	wantAll(t, properties(t, raw), "state=unreachable", "handshakes=1", "reason=connectionRefused")
}

// A server that says nothing is left after a few tries.
func TestSilentServer(t *testing.T) {
	tg, count := server(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	o := testOptions()
	o.HandshakeTimeout = 100 * time.Millisecond
	_, raw := scan(t, allow(tg), o)
	wantAll(t, properties(t, raw), "reason=timeout", "reason=aborted", "state=undetermined")
	if n := count.Load(); n > maxSilent {
		t.Errorf("%d connections", n)
	}
}

func TestHandshakeBudget(t *testing.T) {
	tg, count := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	o := testOptions()
	o.HandshakeBudget = 3
	_, raw := scan(t, allow(tg), o)
	wantAll(t, properties(t, raw), "reason=handshakeBudget", "handshakes=3", "state=partial")
	if n := count.Load(); n > 3 {
		t.Errorf("%d connections", n)
	}
}

// Endless handshake data is cut off.
func TestHandshakeByteLimit(t *testing.T) {
	c, s := net.Pipe()
	defer func() { _ = s.Close() }()
	l := &limitedConn{c, 10}
	go func() { _, _ = s.Write(make([]byte, 100)) }()
	n, err := l.Read(make([]byte, 100))
	if n != 10 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := l.Read(make([]byte, 1)); err == nil {
		t.Fatal("no limit")
	}
}

func TestOptionLimits(t *testing.T) {
	for _, o := range []Options{
		{HandshakeTimeout: 2 * time.Minute}, {TargetTimeout: -1}, {Timeout: 25 * time.Hour},
		{HandshakeBudget: 513}, {HandshakeBudget: -1}, {Delay: time.Minute},
	} {
		if _, err := Scan(context.Background(), allow(Target{Host: "127.0.0.1", Port: 1}), o); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, allow(Target{Host: "127.0.0.1", Port: 1}), testOptions()); err == nil {
		t.Fatal("no error")
	}
}

// A name is looked up once, with a final dot; all connections go to the address
// found then.
func TestNameResolvedOnce(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13})
	r := &countingResolver{ips: []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("2001:db8::1")}}
	o := testOptions()
	o.Resolver = r
	var dialed []string
	o.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return loopbackDial(ctx, network, address)
	}
	a := allow(Target{Host: "one.pqtrail.test", Port: tg.Port, AllowPrivate: true},
		Target{Host: "one.pqtrail.test", Port: tg.Port, ServerName: "two.pqtrail.test", AllowPrivate: true})
	_, raw := scan(t, a, o)
	if !slices.Equal(r.calls, []string{"one.pqtrail.test."}) {
		t.Errorf("lookups %v", r.calls)
	}
	slices.Sort(dialed)
	if got := slices.Compact(dialed); !slices.Equal(got, []string{address(netip.MustParseAddr("127.0.0.1"), tg.Port)}) {
		t.Errorf("dialed %v", got)
	}
	wantAll(t, properties(t, raw), "ip=127.0.0.1", "addresses=2", "sni=two.pqtrail.test")
}

// A name must not lead to an address that may not be scanned.
func TestNameResolvesToForbiddenAddress(t *testing.T) {
	o := testOptions()
	o.Resolver = &countingResolver{ips: []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("::ffff:169.254.169.254"), netip.MustParseAddr("0.0.0.0"),
	}}
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed")
		return nil, net.ErrClosed
	}
	_, raw := scan(t, allow(Target{Host: "meta.pqtrail.test", Port: 80}), o)
	wantAll(t, properties(t, raw), "reason=addressNotAllowed", "state=resolve")
}

// Whoever controls the DNS record must not steer the scan into the operator's
// own network, and not to a metadata service even if private addresses are on.
func TestNameResolvesToInternalAddress(t *testing.T) {
	internal := []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1",
		"fd12::1", "64:ff9b::7f00:1", "2002:a00:1::1", "240.0.0.1", "198.18.0.1"}
	never := []string{"fd00:ec2::254", "100.100.100.200", "64:ff9b::a9fe:a9fe", "169.254.169.254", "fe80::1"}
	check := func(ip string, allowPrivate bool) {
		o := testOptions()
		o.Resolver = &countingResolver{ips: []netip.Addr{netip.MustParseAddr(ip)}}
		dials := 0
		o.Dial = func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, net.ErrClosed
		}
		_, raw := scan(t, allow(Target{Host: "name.pqtrail.test", Port: 443, AllowPrivate: allowPrivate}), o)
		if dials != 0 {
			t.Errorf("%s (allowPrivate %v): dialed", ip, allowPrivate)
		}
		wantAll(t, properties(t, raw), "reason=addressNotAllowed")
	}
	for _, ip := range internal {
		check(ip, false)
	}
	for _, ip := range never {
		check(ip, false)
		check(ip, true)
	}
	for _, ip := range []string{"93.184.216.34", "2606:4700::1111", "64:ff9b::5db8:d822"} {
		if !resolvable(netip.MustParseAddr(ip), false) {
			t.Errorf("%s refused", ip)
		}
	}
}
