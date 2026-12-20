package tlsscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"pqtrail/internal/cbom"
)

// Resolver looks up the addresses of a name; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options adjusts a scan. Zero values mean the default.
type Options struct {
	HandshakeTimeout time.Duration // per connection, default 10 s, at most 1 min
	TargetTimeout    time.Duration // per target, default 3 min, at most 1 h
	Timeout          time.Duration // whole scan, default 30 min, at most 24 h
	HandshakeBudget  int           // connections per target, default 128, at most 512
	Delay            time.Duration // pause before each further connection, default 100 ms, at most 10 s

	// Resolver and Dial replace the system's. Dial is only called with
	// "tcp" and an address made of the resolved IP and the allowed port.
	Resolver Resolver
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
}

// Used when Options has none. Tests replace them by functions that fail.
var (
	systemResolver Resolver = net.DefaultResolver
	systemDial              = (&net.Dialer{}).DialContext
)

func (o Options) withDefaults() (Options, error) {
	for _, d := range []struct {
		name     string
		v        *time.Duration
		def, top time.Duration
	}{
		{"HandshakeTimeout", &o.HandshakeTimeout, 10 * time.Second, time.Minute},
		{"TargetTimeout", &o.TargetTimeout, 3 * time.Minute, time.Hour},
		{"Timeout", &o.Timeout, 30 * time.Minute, 24 * time.Hour},
		{"Delay", &o.Delay, 100 * time.Millisecond, 10 * time.Second},
	} {
		if *d.v == 0 {
			*d.v = d.def
		}
		if *d.v < 0 || *d.v > d.top {
			return o, fmt.Errorf("tlsscan: %s must be between 0 and %s", d.name, d.top)
		}
	}
	if o.HandshakeBudget == 0 {
		o.HandshakeBudget = 128
	}
	if o.HandshakeBudget < 0 || o.HandshakeBudget > 512 {
		return o, errors.New("tlsscan: HandshakeBudget must be between 0 and 512")
	}
	if o.Resolver == nil {
		o.Resolver = systemResolver
	}
	if o.Dial == nil {
		o.Dial = systemDial
	}
	return o, nil
}

type scanner struct {
	ctx      context.Context // whole scan
	o        Options
	offers   map[uint16]offer
	dialed   bool
	resolved map[string]answer
}

type answer struct {
	ips    []netip.Addr
	reason string
}

type resolution struct {
	ip     netip.Addr
	count  int
	reason string
}

// Scan connects to the targets of a, one after the other, and describes what
// they accept. Without a valid allowlist nothing is contacted.
//
// Servers that cannot be reached or do not answer are no error; they are listed
// in metadata.properties, as is everything else that stayed undetermined. If
// Options.Timeout ends the scan, the rest is listed there too. If ctx ends,
// Scan returns its error.
func Scan(ctx context.Context, a *Allowlist, o Options) (*cbom.BOM, error) {
	a, err := a.checked()
	if err != nil {
		return nil, err
	}
	if o, err = o.withDefaults(); err != nil {
		return nil, err
	}
	scanCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	s := &scanner{ctx: scanCtx, o: o, offers: map[uint16]offer{}, resolved: map[string]answer{}}
	for _, v := range versions {
		s.offers[v] = offerable(v)
	}
	var results []*targetResult
	for _, t := range a.Targets {
		results = append(results, s.target(t))
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("tlsscan: %w", err)
		}
	}
	return s.bom(a, results)
}

func (s *scanner) target(t Target) *targetResult {
	res := &targetResult{target: t}
	ctx, cancel := context.WithTimeout(s.ctx, s.o.TargetTimeout)
	defer cancel()
	p := &prober{s: s, ctx: ctx, res: res, seen: map[[32]byte]int{}}
	r := s.resolve(ctx, t)
	if r.reason != "" {
		p.gap(0, "target", nil, r.reason)
		return res
	}
	res.ip, res.addresses = r.ip, r.count
	p.addr = address(r.ip, t.Port)
	p.enumerate()
	return res
}

// resolve looks a name up once per scan. All later connections use an address
// found then, whatever DNS says by now.
func (s *scanner) resolve(ctx context.Context, t Target) resolution {
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		return resolution{ip: ip, count: 1}
	}
	found := s.lookup(ctx, t.Host)
	if found.reason != "" {
		return resolution{reason: found.reason}
	}
	var ips []netip.Addr
	for _, ip := range found.ips {
		if resolvable(ip, t.AllowPrivate) && !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return resolution{reason: whyAddress}
	}
	// The order of DNS answers changes; the smallest IPv4 address (or else IPv6
	// address) does not.
	return resolution{ip: slices.MinFunc(ips, netip.Addr.Compare), count: len(ips)}
}

func (s *scanner) lookup(ctx context.Context, host string) answer {
	if r, ok := s.resolved[host]; ok {
		return r
	}
	if s.ctx.Err() != nil {
		return answer{reason: whyScan}
	}
	ctx, cancel := context.WithTimeout(ctx, s.o.HandshakeTimeout)
	defer cancel()
	// The final dot keeps the resolver from appending a search domain, which
	// would lead to a host that nobody allowed.
	found, err := s.o.Resolver.LookupNetIP(ctx, "ip", host+".")
	var r answer
	for _, ip := range found {
		r.ips = append(r.ips, ip.Unmap().WithZone(""))
	}
	if err != nil || len(found) == 0 {
		r = answer{reason: whyResolve}
	}
	s.resolved[host] = r
	return r
}
