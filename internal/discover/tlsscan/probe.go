package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// maxHandshakeBytes bounds what is read from a server per connection. The
// largest message crypto/tls accepts is a 256 KiB certificate list.
const maxHandshakeBytes = 1 << 20

// offer is the content of one ClientHello. Empty suites or groups are not
// allowed; for TLS 1.3 the suites cannot be chosen.
type offer struct {
	version uint16
	suites  []uint16
	groups  []tls.CurveID
}

type status int

const (
	undetermined status = iota
	accepted            // the server answered with a ServerHello for the offer
	refused             // the server said that it does not want the offer
)

// Words for why something could not be determined.
const (
	whyTimeout     = "timeout"
	whyTarget      = "targetTimeout"
	whyScan        = "scanTimeout"
	whyConnRefused = "connectionRefused"
	whyConnFailed  = "connectionFailed"
	whyReset       = "reset"
	whyClosed      = "closed"
	whyNotTLS      = "notTLS"
	whyLimit       = "limit"
	whyProtocol    = "protocolError"
	whyCert        = "certificateUnsupported"
	whyCertCurve   = "certificateCurve"
	whyBudget      = "handshakeBudget"
	whyAborted     = "aborted"
	whyUnoffered   = "notOffered"
	whyResolve     = "resolveFailed"
	whyAddress     = "addressNotAllowed"
)

type outcome struct {
	status     status
	reason     string // for undetermined; also why an accepted handshake did not finish
	suite      uint16 // accepted only
	group      tls.CurveID
	certs      []*x509.Certificate
	clientAuth bool // a client certificate was requested
}

var errTooMuch = errors.New("tlsscan: too many bytes from server")

// limitedConn fails after a number of bytes were read.
type limitedConn struct {
	net.Conn
	left int
}

func (c *limitedConn) Read(b []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	if len(b) > c.left {
		b = b[:c.left]
	}
	n, err := c.Conn.Read(b)
	c.left -= n
	return n, err
}

func clientConfig(o offer, serverName string) *tls.Config {
	return &tls.Config{
		// The scanner reports certificates, it does not trust the server and
		// sends it nothing.
		InsecureSkipVerify:     true, // #nosec G402 -- see above
		MinVersion:             o.version,
		MaxVersion:             o.version,
		CipherSuites:           o.suites,
		CurvePreferences:       o.groups,
		ServerName:             serverName,
		SessionTicketsDisabled: true,
		Renegotiation:          tls.RenegotiateNever,
	}
}

// handshake runs one handshake on conn and closes it. ctx must have a deadline.
func handshake(ctx context.Context, conn net.Conn, o offer, serverName string) outcome {
	defer func() { _ = conn.Close() }() // without close_notify: nothing more is sent
	var out outcome
	cfg := clientConfig(o, serverName)
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		out.clientAuth = true
		return &tls.Certificate{}, nil // none
	}
	c := tls.Client(&limitedConn{conn, maxHandshakeBytes}, cfg)
	err := c.HandshakeContext(ctx)
	st := c.ConnectionState()
	// The suite is set once a ServerHello for an offered version and suite
	// arrived. What fails later (a client certificate is required, the
	// certificate cannot be used) does not change what the server chose.
	if st.Version == o.version && st.CipherSuite != 0 {
		out.status, out.suite, out.group, out.certs = accepted, st.CipherSuite, st.CurveID, st.PeerCertificates
	}
	if err != nil {
		no, why := classify(err)
		out.reason = why
		if out.status != accepted && no {
			out.status = refused
		}
	}
	return out
}

// Alerts that mean "I do not support what you offer" (RFC 8446, section 6.2).
// Servers send the others for many reasons, so they prove nothing.
var refusalAlerts = []string{"tls: handshake failure", "tls: protocol version not supported", "tls: insufficient security level"}

// classify maps a handshake error to a fixed word and says whether it is a
// refusal. Error text may contain server data and never leaves this function.
// crypto/tls has no error types for most cases; text that a later Go version
// changes ends up as undetermined, which tests notice.
func classify(err error) (refusal bool, reason string) {
	var op *net.OpError
	var rec tls.RecordHeaderError
	text := err.Error()
	switch {
	case errors.Is(err, errTooMuch):
		return false, whyLimit
	case errors.As(err, &op) && op.Op == "remote error":
		alert := op.Err.Error()
		if slices.Contains(refusalAlerts, alert) {
			return true, "alert"
		}
		return false, "alert:" + alertWord(alert)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, os.ErrDeadlineExceeded):
		return false, whyTimeout
	case strings.HasPrefix(text, "tls: server selected unsupported protocol version"):
		return true, "otherVersion"
	case errors.As(err, &rec):
		return false, whyNotTLS
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return false, whyReset
	case strings.HasSuffix(text, "EOF"):
		return false, whyClosed
	case strings.HasPrefix(text, "tls: failed to parse certificate"),
		strings.HasPrefix(text, "tls: server's certificate"),
		strings.HasPrefix(text, "tls: server sent certificate containing RSA key larger"):
		return false, whyCert
	case strings.Contains(text, "exceeds maximum of"):
		return false, whyLimit
	}
	return false, whyProtocol
}

// alertWord turns the fixed alert texts of crypto/tls into one word. An alert
// number that crypto/tls does not know gives "alert(N)".
func alertWord(text string) string {
	text = strings.TrimPrefix(text, "tls: ")
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '(', r == ')':
			return r
		}
		return '-'
	}, text)
}

func classifyDial(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return whyTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return whyConnRefused
	}
	return whyConnFailed
}

// offerable returns what this build and configuration of crypto/tls (GODEBUG,
// FIPS mode) really puts into a ClientHello for version v. The hello goes
// through an in-memory pipe, not the network.
func offerable(v uint16) offer {
	o := offer{version: v}
	for id := range suites {
		o.suites = append(o.suites, id)
	}
	for _, g := range groups {
		o.groups = append(o.groups, g.id)
	}
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	got := make(chan offer, 1)
	go func() {
		defer close(got)
		defer func() { _ = server.Close() }()
		srv := tls.Server(server, &tls.Config{
			MinVersion: tls.VersionTLS10, // #nosec G402 -- only reads our own hello
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				got <- offer{v, slices.Clone(h.CipherSuites), slices.Clone(h.SupportedCurves)}
				return nil, errors.New("done")
			},
		})
		_ = srv.Handshake()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = tls.Client(client, clientConfig(o, "")).HandshakeContext(ctx)
	_ = client.Close()
	real := <-got
	res := offer{version: v}
	for _, id := range real.suites {
		if _, ok := suites[id]; ok {
			res.suites = append(res.suites, id)
		}
	}
	for _, g := range groups { // fixed order
		if slices.Contains(real.groups, g.id) && (v == tls.VersionTLS13 || !g.tls13) {
			res.groups = append(res.groups, g.id)
		}
	}
	slices.Sort(res.suites)
	return res
}
