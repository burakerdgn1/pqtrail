package measure

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

var tlsVersions = map[string]uint16{"1.0": tls.VersionTLS10, "1.1": tls.VersionTLS11, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}

var tlsGroups = map[string]tls.CurveID{
	"X25519": tls.X25519, "P-256": tls.CurveP256, "P-384": tls.CurveP384, "P-521": tls.CurveP521,
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
}

func suiteID(name string) (uint16, error) {
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		if s.Name == name {
			return s.ID, nil
		}
	}
	return 0, fmt.Errorf("unknown cipher suite %q", name)
}

const ioTimeout = 5 * time.Second

// servers starts the TLS servers of the example on 127.0.0.1.
func (b *builder) servers(ctx context.Context, f *Fixture) error {
	for _, s := range b.recipe.Servers {
		at := "server:" + s.Name
		if s.Name == "" || f.places[at] != "" {
			return fmt.Errorf("bad server name %q", s.Name)
		}
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addr, ok := l.Addr().(*net.TCPAddr)
		if !ok {
			return errors.New("not a TCP listener")
		}
		f.Input.Targets = append(f.Input.Targets, Target{Host: "127.0.0.1", Port: addr.Port, ServerName: s.ServerName})
		f.places[at], f.addrs[at] = at, "127.0.0.1:"+strconv.Itoa(addr.Port)
		if s.Mode == "down" {
			if err := l.Close(); err != nil {
				return err
			}
			continue
		}
		handle, err := b.handler(s)
		if err != nil {
			_ = l.Close()
			return fmt.Errorf("server %q: %w", s.Name, err)
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				wg.Go(func() {
					defer func() { _ = c.Close() }()
					_ = c.SetDeadline(time.Now().Add(ioTimeout))
					handle(c)
				})
			}
		})
		f.closers = append(f.closers, func() { _ = l.Close(); wg.Wait() })
	}
	return nil
}

func (b *builder) handler(s ServerSpec) (func(net.Conn), error) {
	switch s.Mode {
	case "close":
		return func(net.Conn) {}, nil
	case "http":
		return func(c net.Conn) {
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}, nil
	case "", "alert":
	default:
		return nil, fmt.Errorf("unknown mode %q", s.Mode)
	}
	cfg, err := b.tlsConfig(s)
	if err != nil {
		return nil, err
	}
	return func(c net.Conn) {
		t := tls.Server(c, cfg)
		if t.Handshake() == nil {
			_, _ = t.Read(make([]byte, 1)) // until the client is done
			_ = t.Close()
		}
	}, nil
}

func (b *builder) tlsConfig(s ServerSpec) (*tls.Config, error) {
	cfg := &tls.Config{ // #nosec G402 -- old versions are what some examples are about
		MinVersion: tlsVersions[s.Min], MaxVersion: tlsVersions[s.Max], SessionTicketsDisabled: true,
	}
	if cfg.MinVersion == 0 || cfg.MaxVersion == 0 || len(s.Chain) == 0 || len(s.Groups) > 1 {
		return nil, errors.New("min, max, chain and at most one group are required")
	}
	for _, n := range s.Suites {
		id, err := suiteID(n)
		if err != nil {
			return nil, err
		}
		cfg.CipherSuites = append(cfg.CipherSuites, id)
	}
	for _, n := range s.Groups {
		g, ok := tlsGroups[n]
		if !ok {
			return nil, fmt.Errorf("unknown group %q", n)
		}
		cfg.CurvePreferences = append(cfg.CurvePreferences, g)
	}
	var crt tls.Certificate
	for _, n := range s.Chain {
		der := b.certs[n]
		if der == nil {
			return nil, fmt.Errorf("unknown certificate %q", n)
		}
		crt.Certificate = append(crt.Certificate, der)
	}
	crt.PrivateKey = b.keys[b.recipe.Certs[s.Chain[0]].Key].signer
	cfg.Certificates = []tls.Certificate{crt}
	switch s.ClientAuth {
	case "":
	case "request":
		cfg.ClientAuth = tls.RequestClientCert
	case "require":
		cfg.ClientAuth = tls.RequireAnyClientCert
	default:
		return nil, fmt.Errorf("unknown clientAuth %q", s.ClientAuth)
	}
	if s.Mode == "alert" || s.RequireSNI {
		cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if s.Mode == "alert" || h.ServerName != s.ServerName {
				return nil, errors.New("handshake refused by the example")
			}
			return nil, nil
		}
	}
	return cfg, nil
}
