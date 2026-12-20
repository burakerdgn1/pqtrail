package tlsscan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"pqtrail/internal/cbom"
	"pqtrail/internal/discover/keyfiles"
)

const (
	sourceTLS   = "tls"
	toolName    = "pqtrail-scanner-tls"
	toolVersion = "0.1.0"
	rootName    = "tls-targets"

	propPrefix   = "pqtrail:tls."
	propSkipped  = propPrefix + "skipped."
	maxSkipPaths = 50
)

// limitations is written to the CBOM: what this scanner cannot see.
var limitations = []string{
	"Only options that Go crypto/tls can offer are tested (see pqtrail:tls.offered); a server may accept more.",
	"Not offered, so not visible: SSL 2.0 and SSL 3.0, DTLS, QUIC and STARTTLS.",
	"Not offered, so not visible: finite-field DHE, static DH and ECDH, PSK, SRP, anonymous, NULL, export, DES, CCM, Camellia, ARIA, SEED, SM4 and GOST cipher suites.",
	"Not offered, so not visible: the groups ffdhe*, X448, brainpool*, secp256k1, secp224r1, SM2, ML-KEM-512, ML-KEM-768 without a classical part, and draft Kyber hybrids.",
	"TLS 1.3 cipher suites cannot be restricted in Go: all are offered at once and only the one the server chose is reported.",
	"Signature algorithms cannot be restricted in Go: of several certificates only those the server chose for the tested versions, suites and groups are reported. The signature scheme of the handshake is not visible.",
	"Certificates that Go cannot use (for example Ed448, brainpool, RSA above 8192 bits) are listed as undetermined, not described.",
	"Groups are tested per version, not per cipher suite; tlsGroups of a suite lists the groups of its version.",
	"One address per name is tested, without client certificate and without ALPN. Trust, validity and revocation of certificates are not judged.",
}

// Target states counted in metadata. Complete targets are not counted.
const (
	skipResolve      = "resolve"      // name without usable address
	skipUnreachable  = "unreachable"  // no TCP connection
	skipNotTLS       = "notTLS"       // answers, but not with TLS
	skipRefused      = "refused"      // refuses every version offered
	skipUndetermined = "undetermined" // no version accepted, some undetermined
	skipPartial      = "partial"      // some of the results are undetermined
)

var skipStates = []string{skipResolve, skipUnreachable, skipNotTLS, skipRefused, skipUndetermined, skipPartial}

func (r *targetResult) state() string {
	reasons := map[string]bool{}
	for _, g := range r.gaps {
		if g.reason != whyUnoffered {
			reasons[g.reason] = true
		}
	}
	switch {
	case !r.ip.IsValid() && (reasons[whyResolve] || reasons[whyAddress]):
		return skipResolve
	case len(r.accepted) > 0 && (len(reasons) > 0 || r.certsCut > 0):
		return skipPartial
	case len(r.accepted) > 0:
		return "complete"
	case r.handshakes == 1 && (reasons[whyConnRefused] || reasons[whyConnFailed]):
		return skipUnreachable
	case reasons[whyNotTLS]:
		return skipNotTLS
	case len(reasons) == 0 && len(r.refused) > 0:
		return skipRefused
	}
	return skipUndetermined
}

// uses collects, for one target, the roles and versions of each algorithm.
type uses struct {
	comps map[string]cbom.Component
	roles map[string]map[string]bool
	vers  map[string]map[string]bool
}

func (u *uses) add(c cbom.Component, role string, v uint16) {
	if _, ok := u.comps[c.BOMRef]; !ok {
		u.comps[c.BOMRef] = c
		u.roles[c.BOMRef] = map[string]bool{}
		u.vers[c.BOMRef] = map[string]bool{}
	}
	u.roles[c.BOMRef][role] = true
	u.vers[c.BOMRef][versionName(v)] = true
}

func list(m map[string]bool) string { return strings.Join(slices.Sorted(maps.Keys(m)), ",") }

// context returns the additionalContext of an occurrence: space-free tokens.
func (t Target) context(tokens ...string) string {
	if sni := t.sni(); sni != "" {
		tokens = append(tokens, "sni="+sni)
	}
	return strings.Join(tokens, " ")
}

func at(c cbom.Component, location, context string) cbom.Component {
	c.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: location, AdditionalContext: context}}}
	return c
}

func (r *targetResult) components() ([]cbom.Component, error) {
	loc := r.target.Location()
	u := &uses{map[string]cbom.Component{}, map[string]map[string]bool{}, map[string]map[string]bool{}}
	var out []cbom.Component
	for _, v := range r.accepted {
		c, err := protocol(v, u)
		if err != nil {
			return nil, err
		}
		out = append(out, at(c, loc, r.target.context("tls:protocol")))
	}
	for _, ref := range slices.Sorted(maps.Keys(u.comps)) {
		out = append(out, at(u.comps[ref], loc, r.target.context("tls:"+list(u.roles[ref]), "versions="+list(u.vers[ref]))))
	}
	for _, f := range r.certs {
		role := "chain"
		if f.leaf {
			role = "leaf"
		}
		for _, c := range keyfiles.CertificateComponents(loc, f.cert) {
			c.SetProp(cbom.PropSource, sourceTLS)
			for i := range c.Evidence.Occurrences {
				o := &c.Evidence.Occurrences[i]
				tokens := []string{o.AdditionalContext}
				if c.CryptoProperties.AssetType == "certificate" {
					tokens = append(tokens, "certificate="+role)
				}
				o.AdditionalContext = r.target.context(tokens...)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// protocol describes one accepted version. It holds nothing that identifies the
// server, so servers with the same settings share the asset.
func protocol(v versionResult, u *uses) (cbom.Component, error) {
	type cipherSuite struct {
		Name        string   `json:"name"`
		Identifiers []string `json:"identifiers"`
		Algorithms  []string `json:"algorithms"`
		TLSGroups   []string `json:"tlsGroups,omitempty"`
	}
	var list []cipherSuite
	for _, id := range v.suites {
		s := suites[id]
		cs := cipherSuite{Name: s.name, Identifiers: []string{fmt.Sprintf("0x%02X", id>>8), fmt.Sprintf("0x%02X", id&0xff)}}
		use := func(c cbom.Component, role string) {
			u.add(c, role, v.version)
			cs.Algorithms = append(cs.Algorithms, c.BOMRef)
		}
		for _, c := range s.algs {
			use(c, "cipher-suite")
		}
		if s.rsaKX {
			use(rsaKeyTransport, "key-exchange")
		} else {
			for _, gid := range v.groups {
				g, _ := groupByID(gid)
				use(g.alg, "key-exchange")
			}
			cs.TLSGroups = groupNames(v.groups)
		}
		slices.Sort(cs.Algorithms)
		list = append(list, cs)
	}
	slices.SortFunc(list, func(a, b cipherSuite) int { return cmp.Compare(a.Name, b.Name) })
	raw, err := json.Marshal(map[string]any{"type": "tls", "version": versionName(v.version), "cipherSuites": list})
	if err != nil {
		return cbom.Component{}, err
	}
	c := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: "TLS " + versionName(v.version),
		CryptoProperties: &cbom.CryptoProperties{AssetType: "protocol", Extra: cbom.Extra{"protocolProperties": raw}},
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: "resolved"}, {Name: cbom.PropSource, Value: sourceTLS},
		},
	}
	c.BOMRef, err = cbom.StableRef(&c)
	return c, err
}

func (s *scanner) bom(a *Allowlist, results []*targetResult) (*cbom.BOM, error) {
	one := 1
	b := &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: cbom.SpecVersion, Version: &one}
	root := cbom.Dependency{Ref: cbom.RootRef}
	for _, r := range results {
		comps, err := r.components()
		if err != nil {
			return nil, fmt.Errorf("tlsscan: %w", err)
		}
		for _, c := range comps {
			root.DependsOn = append(root.DependsOn, c.BOMRef)
		}
		b.Components = append(b.Components, comps...)
	}
	b.Dependencies = []cbom.Dependency{root}
	props, err := json.Marshal(s.properties(a, results))
	if err != nil {
		return nil, fmt.Errorf("tlsscan: %w", err)
	}
	tools, err := json.Marshal(map[string]any{"components": []map[string]string{
		{"type": "application", "name": toolName, "version": toolVersion},
	}})
	if err != nil {
		return nil, fmt.Errorf("tlsscan: %w", err)
	}
	b.Metadata = &cbom.Metadata{
		Component: &cbom.Component{Type: "application", BOMRef: cbom.RootRef, Name: rootName},
		Extra:     cbom.Extra{"properties": props, "tools": tools},
	}
	if err := cbom.Normalize(b); err != nil {
		return nil, fmt.Errorf("tlsscan: %w", err)
	}
	return b, nil
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// properties lists, next to what was allowed and offered, everything that is
// not a component: refusals and gaps.
func (s *scanner) properties(a *Allowlist, results []*targetResult) []property {
	var out []property
	add := func(name string, tokens ...string) {
		out = append(out, property{propPrefix + name, strings.Join(slices.DeleteFunc(tokens, func(t string) bool { return t == "" }), " ")})
	}
	add("authorization", a.Authorization)
	add("targets", strconv.Itoa(len(results)))
	for _, src := range hybridSources() {
		add("hybrid.source", hybridSourceTokens(src)...)
	}
	for _, l := range limitations {
		add("limitation", l)
	}
	for _, v := range versions {
		o := s.offers[v]
		if len(o.suites) == 0 || len(o.groups) == 0 {
			add("notOffered", "version="+versionName(v))
			continue
		}
		add("offered", "version="+versionName(v), "suites="+strings.Join(suiteNames(o.suites), ","))
		add("offered", "version="+versionName(v), "groups="+strings.Join(groupNames(o.groups), ","))
	}
	counts := map[string]int{}
	var paths []string
	for _, r := range results {
		where := r.target.context(r.target.Location())
		state := r.state()
		counts[state]++
		if state != "complete" && !slices.Contains(paths, r.target.Location()) {
			paths = append(paths, r.target.Location())
		}
		line := []string{where, "state=" + state, "handshakes=" + strconv.Itoa(r.handshakes)}
		if r.ip.IsValid() {
			line = append(line, "ip="+r.ip.String(), "addresses="+strconv.Itoa(r.addresses))
		}
		if r.target.AllowPrivate {
			line = append(line, "allowPrivate=true")
		}
		if r.clientAuth {
			line = append(line, "clientCertificate=requested")
		}
		if r.certsCut > 0 {
			line = append(line, "certificatesNotReported="+strconv.Itoa(r.certsCut))
		}
		add("target", line...)
		add("hybrid", hybridFromResult(r).propertyTokens()...)
		for _, v := range r.refused {
			add("refused", where, "version="+versionName(v))
		}
		for _, v := range r.accepted {
			refusedItems(add, where, v)
		}
		for _, g := range r.gaps {
			ver, items := "", g.what
			if g.version != 0 {
				ver = "version=" + versionName(g.version)
			}
			if len(g.items) > 0 {
				items += "=" + strings.Join(g.items, ",")
			}
			if g.what == "version" || g.what == "target" {
				items = ""
			}
			add("undetermined", where, ver, items, "reason="+g.reason)
		}
	}
	for _, st := range skipStates {
		out = append(out, property{propSkipped + st, strconv.Itoa(counts[st])})
	}
	slices.Sort(paths)
	for _, p := range paths[:min(len(paths), maxSkipPaths)] {
		out = append(out, property{propSkipped + "path", p})
	}
	return out
}

func refusedItems(add func(string, ...string), where string, v versionResult) {
	if len(v.noSuites) > 0 {
		add("refused", where, "version="+versionName(v.version), "suites="+strings.Join(suiteNames(v.noSuites), ","))
	}
	if len(v.noGroups) > 0 {
		add("refused", where, "version="+versionName(v.version), "groups="+strings.Join(groupNames(v.noGroups), ","))
	}
}
