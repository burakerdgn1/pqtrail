package tlsscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Limits for what one target can add to the CBOM.
const (
	maxChain       = 16
	maxTargetCerts = 64
	maxCertBytes   = 64 << 10
	// After this many timeouts or failed connections in a row a target is left
	// alone.
	maxSilent = 3
)

// versionResult is what is known about one protocol version of a target.
type versionResult struct {
	version  uint16
	suites   []uint16 // accepted
	noSuites []uint16 // refused
	groups   []tls.CurveID
	noGroups []tls.CurveID
}

// gap is something that could not be determined.
type gap struct {
	version uint16 // 0: the whole target
	what    string // "version", "suites", "groups", "certificate"
	items   []string
	reason  string
}

type foundCert struct {
	cert *x509.Certificate
	leaf bool
}

type targetResult struct {
	target     Target
	ip         netip.Addr
	addresses  int
	handshakes int
	accepted   []versionResult
	refused    []uint16
	gaps       []gap
	certs      []foundCert
	certsCut   int
	clientAuth bool
}

// prober runs the handshakes for one target.
type prober struct {
	s      *scanner
	ctx    context.Context // target timeout
	res    *targetResult
	addr   string
	silent int
	stop   string // reason for not connecting any more
	seen   map[[32]byte]int
}

// try runs one handshake, or none if a limit was reached.
func (p *prober) try(o offer) outcome {
	if len(o.groups) == 0 || len(o.suites) == 0 {
		return outcome{reason: whyUnoffered}
	}
	if p.stop == "" && p.res.handshakes >= p.s.o.HandshakeBudget {
		p.stop = whyBudget
	}
	if p.stop == "" && p.s.dialed {
		p.pause()
	}
	p.expired()
	if p.stop != "" {
		return outcome{reason: p.stop}
	}
	p.res.handshakes++
	p.s.dialed = true
	ctx, cancel := context.WithTimeout(p.ctx, p.s.o.HandshakeTimeout)
	defer cancel()
	conn, err := p.s.o.Dial(ctx, "tcp", p.addr)
	var out outcome
	if err != nil {
		out.reason = classifyDial(err)
		if p.res.handshakes == 1 {
			p.silent = maxSilent // nobody there
		}
	} else {
		out = handshake(ctx, conn, o, p.res.target.sni())
	}
	if out.status == undetermined {
		p.expired()
		if p.stop != "" {
			out.reason = p.stop // not the server's fault
			return out
		}
	}
	p.record(o.version, out)
	return out
}

func (p *prober) record(v uint16, out outcome) {
	p.res.clientAuth = p.res.clientAuth || out.clientAuth
	if out.status == accepted {
		p.addCerts(out.certs)
		if len(out.certs) == 0 {
			p.gap(v, "certificate", nil, out.reason)
		}
	}
	switch {
	case out.status == undetermined && slices.Contains([]string{whyTimeout, whyConnRefused, whyConnFailed}, out.reason):
		if p.silent++; p.silent >= maxSilent && p.stop == "" {
			p.stop = whyAborted
		}
	default:
		p.silent = 0
	}
}

func (p *prober) pause() {
	t := time.NewTimer(p.s.o.Delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.ctx.Done():
	}
}

// expired sets stop if the time for the target or the scan is over.
func (p *prober) expired() {
	switch {
	case p.stop != "":
	case p.s.ctx.Err() != nil:
		p.stop = whyScan
	case p.ctx.Err() != nil:
		p.stop = whyTarget
	}
}

func (p *prober) gap(v uint16, what string, items []string, reason string) {
	for _, g := range p.res.gaps {
		if g.version == v && g.what == what && g.reason == reason && slices.Equal(g.items, items) {
			return
		}
	}
	p.res.gaps = append(p.res.gaps, gap{v, what, items, reason})
}

func (p *prober) addCerts(chain []*x509.Certificate) {
	for i, c := range chain {
		if i >= maxChain || len(c.Raw) > maxCertBytes {
			p.res.certsCut++
			continue
		}
		h := sha256.Sum256(c.Raw)
		if j, ok := p.seen[h]; ok {
			p.res.certs[j].leaf = p.res.certs[j].leaf || i == 0
			continue
		}
		if len(p.res.certs) >= maxTargetCerts {
			p.res.certsCut++
			continue
		}
		p.seen[h] = len(p.res.certs)
		p.res.certs = append(p.res.certs, foundCert{c, i == 0})
	}
}

// enumerate finds out what the target accepts. Cipher suites are found by
// offering all and removing what the server picks until it refuses the rest;
// groups by offering them one at a time.
func (p *prober) enumerate() {
	for _, v := range versions {
		all := p.s.offers[v]
		if len(all.groups) == 0 || len(all.suites) == 0 {
			p.gap(v, "version", nil, whyUnoffered)
			continue
		}
		first := p.version(all)
		if first.status != accepted {
			continue
		}
		r := versionResult{version: v}
		p.suites(&r, all, first)
		p.groups(&r, all, first)
		p.res.accepted = append(p.res.accepted, r)
	}
}

func (p *prober) version(all offer) outcome {
	out := p.try(all)
	if out.status != accepted && all.version == tls.VersionTLS13 {
		// Some middleboxes drop the large hello that a post-quantum key share
		// needs. Ask again without one before drawing a conclusion.
		plain := all
		plain.groups = slices.DeleteFunc(slices.Clone(all.groups), func(id tls.CurveID) bool {
			g, _ := groupByID(id)
			return g.tls13
		})
		if len(plain.groups) > 0 {
			second := p.try(plain)
			if second.status == accepted || out.status == refused {
				out = second
			}
		}
	}
	switch out.status {
	case refused:
		p.res.refused = append(p.res.refused, all.version)
	case undetermined:
		p.gap(all.version, "version", nil, out.reason)
	}
	return out
}

func (p *prober) suites(r *versionResult, all offer, first outcome) {
	r.suites = []uint16{first.suite}
	if r.version == tls.VersionTLS13 {
		// All suites are always offered; the server's choice is all there is.
		return
	}
	rest := slices.Clone(all.suites)
	picked := first.suite
	for {
		rest = slices.DeleteFunc(rest, func(id uint16) bool { return id == picked })
		if len(rest) == 0 {
			return
		}
		out := p.try(offer{r.version, rest, all.groups})
		switch out.status {
		case accepted:
			picked = out.suite
			r.suites = append(r.suites, picked)
			continue
		case refused:
			r.noSuites = rest
		case undetermined:
			p.gap(r.version, "suites", suiteNames(rest), out.reason)
		}
		return
	}
}

func (p *prober) groups(r *versionResult, all offer, first outcome) {
	use := all.suites
	onlyECDSA := false
	if r.version != tls.VersionTLS13 {
		ecdhe := slices.DeleteFunc(slices.Clone(r.suites), func(id uint16) bool { return suites[id].rsaKX })
		if len(ecdhe) == 0 {
			return // no group is ever used
		}
		withRSA := slices.DeleteFunc(slices.Clone(ecdhe), func(id uint16) bool { return suites[id].ecdsa })
		use = withRSA
		if onlyECDSA = len(withRSA) == 0; onlyECDSA {
			use = ecdhe
		}
	}
	for _, g := range all.groups {
		if g == first.group {
			r.groups = append(r.groups, g)
			continue
		}
		out := p.try(offer{r.version, use, []tls.CurveID{g}})
		if out.status == refused && onlyECDSA {
			out = p.withCertCurve(r.version, use, g, out)
		}
		info, _ := groupByID(g)
		switch {
		case out.status == accepted && out.group == g:
			r.groups = append(r.groups, g)
		case out.status == refused:
			r.noGroups = append(r.noGroups, g)
		default:
			reason := out.reason
			if reason == "" {
				reason = whyProtocol
			}
			p.gap(r.version, "groups", []string{info.name}, reason)
		}
	}
}

// withCertCurve repeats a refused group together with the curve of the
// server's ECDSA certificate. Before TLS 1.3 a client that does not list that
// curve cannot use the certificate, so the refusal may not be about g.
func (p *prober) withCertCurve(v uint16, use []uint16, g tls.CurveID, was outcome) outcome {
	var curves []tls.CurveID
	for _, c := range p.res.certs {
		if pub, ok := c.cert.PublicKey.(*ecdsa.PublicKey); ok && c.leaf {
			for _, x := range []struct {
				id   tls.CurveID
				name string
			}{{tls.CurveP256, "P-256"}, {tls.CurveP384, "P-384"}, {tls.CurveP521, "P-521"}} {
				if pub.Params().Name == x.name && !slices.Contains(curves, x.id) {
					curves = append(curves, x.id)
				}
			}
		}
	}
	if len(curves) == 0 || slices.Contains(curves, g) {
		return was
	}
	out := p.try(offer{v, use, append(curves, g)})
	if out.status == accepted && out.group != g {
		// The server prefers the other curve; whether it supports g is open.
		return outcome{reason: whyCertCurve}
	}
	return out
}

func suiteNames(ids []uint16) []string {
	var out []string
	for _, id := range ids {
		out = append(out, suites[id].name)
	}
	slices.Sort(out)
	return out
}

func groupNames(ids []tls.CurveID) []string {
	var out []string
	for _, id := range ids {
		g, _ := groupByID(id)
		out = append(out, g.name)
	}
	slices.Sort(out)
	return out
}

func address(ip netip.Addr, port int) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}
