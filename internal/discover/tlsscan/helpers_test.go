package tlsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

// No test may use the system resolver or dialer: everything a test reaches is
// injected, and only 127.0.0.1.
func TestMain(m *testing.M) {
	systemResolver = failResolver{}
	systemDial = func(context.Context, string, string) (net.Conn, error) {
		panic("tlsscan test: the system dialer must not be used")
	}
	os.Exit(m.Run())
}

type failResolver struct{}

func (failResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	panic("tlsscan test: the system resolver must not be used")
}

// loopbackDial refuses every address but 127.0.0.1.
func loopbackDial(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(address, "127.0.0.1:") {
		return nil, errors.New("test dialer: only 127.0.0.1")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func testOptions() Options {
	return Options{Dial: loopbackDial, Delay: time.Millisecond, HandshakeTimeout: 5 * time.Second}
}

func allow(targets ...Target) *Allowlist {
	return &Allowlist{Version: AllowlistVersion, Authorization: "test server of this process", Targets: targets}
}

// certificate returns a self-signed ECDSA P-256 certificate made now.
func certificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqtrail-test"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0),
		DNSNames: []string{"pqtrail.test"},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

// server listens on 127.0.0.1 and hands every connection to serve.
func server(t *testing.T, serve func(net.Conn)) (Target, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	count := new(atomic.Int64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				serve(c)
			}()
		}
	}()
	return target(t, l.Addr()), count
}

func target(t *testing.T, a net.Addr) Target {
	t.Helper()
	_, port, err := net.SplitHostPort(a.String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return Target{Host: "127.0.0.1", Port: n}
}

func tlsServer(t *testing.T, cfg *tls.Config) (Target, *atomic.Int64) {
	t.Helper()
	if cfg.Certificates == nil {
		cfg.Certificates = []tls.Certificate{certificate(t)}
	}
	return server(t, func(c net.Conn) {
		s := tls.Server(c, cfg)
		if s.Handshake() == nil {
			_, _ = io.Copy(io.Discard, s) // until the scanner closes
		}
	})
}

func scan(t *testing.T, a *Allowlist, o Options) (*cbom.BOM, []byte) {
	t.Helper()
	b, err := Scan(context.Background(), a, o)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatalf("invalid CBOM: %v", err)
	}
	return b, raw
}

func names(b *cbom.BOM) map[string]bool {
	m := map[string]bool{}
	for _, c := range b.Components {
		m[c.Name] = true
	}
	return m
}
