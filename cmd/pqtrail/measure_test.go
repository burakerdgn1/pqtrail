package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
	"pqtrail/internal/discover/image"
	"pqtrail/internal/discover/keyfiles"
	"pqtrail/internal/discover/tlsscan"
	"pqtrail/internal/measure"
)

type loopbackResolver struct{}

func (loopbackResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if strings.TrimSuffix(host, ".") != "localhost" {
		return nil, errors.New("measurement: only localhost")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// TestMeasureSources measures the key-file, image and TLS scanners against
// their corpora (set PQTRAIL_MEASURE=1). TLS servers run inside this process;
// nothing but 127.0.0.1 can be dialled.
func TestMeasureSources(t *testing.T) {
	if os.Getenv("PQTRAIL_MEASURE") == "" {
		t.Skip("PQTRAIL_MEASURE not set")
	}
	scan := func(ctx context.Context, in measure.Input) (*cbom.BOM, error) {
		switch {
		case in.Root != "":
			return keyfiles.ScanDir(ctx, in.Root, keyfiles.Options{})
		case in.Archive != "":
			return image.Scan(ctx, in.Archive, image.Options{})
		}
		a := &tlsscan.Allowlist{Version: tlsscan.AllowlistVersion, Authorization: "measurement servers of this process"}
		for _, x := range in.Targets {
			a.Targets = append(a.Targets, tlsscan.Target{Host: x.Host, Port: x.Port, ServerName: x.ServerName, AllowPrivate: true})
		}
		return tlsscan.Scan(ctx, a, tlsscan.Options{Delay: time.Millisecond, HandshakeTimeout: 2 * time.Second,
			Resolver: loopbackResolver{}, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if !strings.HasPrefix(address, "127.0.0.1:") {
					return nil, errors.New("measurement: only 127.0.0.1")
				}
				var d net.Dialer
				return d.DialContext(ctx, network, address)
			}})
	}
	for _, source := range []string{"keyfile", "tls", "image"} {
		recipes, err := measure.Load("../../corpus", source)
		if err != nil {
			t.Fatal(source, err)
		}
		rep, err := measure.Measure(context.Background(), recipes, scan)
		if err != nil {
			t.Fatal(source, err)
		}
		var out strings.Builder
		if err := rep.WriteText(&out, os.Getenv("PQTRAIL_MEASURE") == "details"); err != nil {
			t.Fatal(err)
		}
		t.Log("\n" + out.String())
	}
}
