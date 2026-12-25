package tlsscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"

	"pqtrail/internal/policy"
)

// Hybrid finding states. "observed" means X25519MLKEM768 was negotiated.
// It is not a conclusion that the endpoint is finished migrating.
const (
	HybridFindingOpen     = "open"
	HybridFindingObserved = "observed"
)

const (
	hybridGroupName     = "X25519MLKEM768"
	classicalGroupName  = "x25519"
	hybridStatusOK      = "accepted"
	hybridStatusNo      = "refused"
	hybridStatusUnknown = "undetermined"
)

// HybridSource is a BSI citation already used by the existing policy packs.
// No new numeric threshold is introduced here.
type HybridSource struct {
	Document string
	Version  string
	Section  string
	Note     string
}

// HybridCheck is the verification of one allowlisted target: the hybrid group,
// the classical group, and the certificate signature, recorded separately.
type HybridCheck struct {
	Location            string
	OfferedHybrid       string
	NegotiatedHybrid    string
	HybridStatus        string
	OfferedClassical    string
	NegotiatedClassical string
	ClassicalStatus     string
	CertSignature       string
	HybridFinding       string
	Note                string
	Sources             []HybridSource
}

// HybridPolicyRules maps a live hybrid check onto policy rule IDs that already
// exist in the packs. It does not add a new threshold. The version of
// tr-02102-2 decides about the hybrid group: 2026-01 does not list it, later
// ones follow BSI's web page of 2026-12-18.
func HybridPolicyRules(h HybridCheck, tlsPolicy policy.Ref) []string {
	var ids []string
	if h.HybridFinding == HybridFindingObserved {
		if tlsPolicy.Version == "2026-01" {
			return []string{"TR02102-2-GROUP-NOT-LISTED"}
		}
		return []string{"TR02102-2-GROUP-HYBRID-USABLE"}
	}
	if h.ClassicalStatus != hybridStatusOK {
		return ids
	}
	ids = append(ids, "TR02102-1-CLASSIC-KA", "TR02102-2-GROUP-NOT-LISTED")
	return ids
}

func hybridSources() []HybridSource {
	return []HybridSource{
		{
			Document: "BSI TR-02102-1", Version: "2026-01", Section: "2.1",
			Note: "sole use of classical key agreement is only recommended until the end of 2031; afterwards only in hybrid combination",
		},
		{
			Document: "BSI TR-02102-2", Version: "2026-01", Section: "3.1.3, 3.4.2",
			Note: "TLS key-agreement groups; BSI intends to recommend hybrid groups after the corresponding standards are adopted. X25519MLKEM768 is not named in Table 10.",
		},
		{
			Document: "BSI TR-02102 Anwendungshinweise (web page)", Version: "2026-12-18", Section: "BSI TR-02102-2, note on TLS 1.3",
			Note: "X25519MLKEM768 can also be used in TLS 1.3, in addition to SecP256r1MLKEM768 and SecP384r1MLKEM1024",
		},
	}
}

func newHybridCheck(location string) HybridCheck {
	return HybridCheck{
		Location:         location,
		OfferedHybrid:    hybridGroupName,
		HybridStatus:     hybridStatusUnknown,
		OfferedClassical: classicalGroupName,
		ClassicalStatus:  hybridStatusUnknown,
		HybridFinding:    HybridFindingOpen,
		Note:             "hybrid group and certificate signature are recorded separately; absence of the hybrid group leaves the finding open",
		Sources:          hybridSources(),
	}
}

func (h *HybridCheck) finish() {
	if h.HybridStatus == hybridStatusOK && h.NegotiatedHybrid == hybridGroupName {
		h.HybridFinding = HybridFindingObserved
		return
	}
	h.HybridFinding = HybridFindingOpen
	h.NegotiatedHybrid = ""
}

// VerifyHybrid contacts only allowlisted targets and checks whether
// X25519MLKEM768 and the classical group X25519 can be negotiated. Certificate
// signatures are recorded separately from the groups. Without a valid
// allowlist nothing is contacted.
func VerifyHybrid(ctx context.Context, a *Allowlist, o Options) ([]HybridCheck, error) {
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
	s.offers[tls.VersionTLS13] = offerable(tls.VersionTLS13)
	s.offers[tls.VersionTLS12] = offerable(tls.VersionTLS12)
	var out []HybridCheck
	for _, t := range a.Targets {
		out = append(out, s.verifyHybrid(t))
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("tlsscan: %w", err)
		}
	}
	return out, nil
}

func (s *scanner) verifyHybrid(t Target) HybridCheck {
	h := newHybridCheck(t.Location())
	ctx, cancel := context.WithTimeout(s.ctx, s.o.TargetTimeout)
	defer cancel()
	res := &targetResult{target: t}
	p := &prober{s: s, ctx: ctx, res: res, seen: map[[32]byte]int{}}
	r := s.resolve(ctx, t)
	if r.reason != "" {
		h.Note = "target was not contacted: " + r.reason
		h.finish()
		return h
	}
	res.ip, res.addresses = r.ip, r.count
	p.addr = address(r.ip, t.Port)

	tls13 := s.offers[tls.VersionTLS13]
	if slices.Contains(tls13.groups, tls.X25519MLKEM768) && len(tls13.suites) > 0 {
		s.probeGroup(p, tls13, tls.X25519MLKEM768, &h, true)
	}
	if slices.Contains(tls13.groups, tls.X25519) && len(tls13.suites) > 0 {
		s.probeGroup(p, tls13, tls.X25519, &h, false)
	}
	if h.ClassicalStatus != hybridStatusOK {
		tls12 := s.offers[tls.VersionTLS12]
		if slices.Contains(tls12.groups, tls.X25519) && len(tls12.suites) > 0 {
			prevStatus, prevNeg := h.ClassicalStatus, h.NegotiatedClassical
			s.probeGroup(p, tls12, tls.X25519, &h, false)
			if h.ClassicalStatus != hybridStatusOK && prevStatus == hybridStatusNo {
				h.ClassicalStatus, h.NegotiatedClassical = prevStatus, prevNeg
			}
		}
	}
	h.finish()
	return h
}

func (s *scanner) probeGroup(p *prober, all offer, id tls.CurveID, h *HybridCheck, hybrid bool) {
	out := p.try(offer{all.version, all.suites, []tls.CurveID{id}})
	status, negotiated := hybridStatusUnknown, ""
	switch {
	case out.status == accepted && out.group == id:
		status = hybridStatusOK
		if g, ok := groupByID(id); ok {
			negotiated = g.name
		}
		if h.CertSignature == "" {
			h.CertSignature = leafSignature(out.certs)
		}
	case out.status == refused:
		status = hybridStatusNo
	}
	if hybrid {
		h.HybridStatus, h.NegotiatedHybrid = status, negotiated
		return
	}
	h.ClassicalStatus, h.NegotiatedClassical = status, negotiated
}

func leafSignature(certs []*x509.Certificate) string {
	if len(certs) == 0 || certs[0] == nil {
		return ""
	}
	return certs[0].SignatureAlgorithm.String()
}

// hybridFromResult derives the same check from a completed inventory scan, so
// the CBOM records the groups and the certificate signature separately without
// extra connections.
func hybridFromResult(r *targetResult) HybridCheck {
	h := newHybridCheck(r.target.Location())
	if !r.ip.IsValid() {
		h.finish()
		return h
	}
	h.HybridStatus, h.NegotiatedHybrid = groupObservation(r, tls.X25519MLKEM768)
	h.ClassicalStatus, h.NegotiatedClassical = groupObservation(r, tls.X25519)
	for _, c := range r.certs {
		if c.leaf && c.cert != nil {
			h.CertSignature = c.cert.SignatureAlgorithm.String()
			break
		}
	}
	h.finish()
	return h
}

func groupObservation(r *targetResult, id tls.CurveID) (status, negotiated string) {
	name := ""
	if g, ok := groupByID(id); ok {
		name = g.name
	}
	refused := false
	for _, v := range r.accepted {
		if slices.Contains(v.groups, id) {
			return hybridStatusOK, name
		}
		if slices.Contains(v.noGroups, id) {
			refused = true
		}
	}
	if refused {
		return hybridStatusNo, ""
	}
	if id == tls.X25519MLKEM768 && slices.Contains(r.refused, tls.VersionTLS13) {
		return hybridStatusNo, ""
	}
	return hybridStatusUnknown, ""
}

func (h HybridCheck) propertyTokens() []string {
	return []string{
		h.Location,
		"hybridOffered=" + h.OfferedHybrid,
		"hybridNegotiated=" + h.NegotiatedHybrid,
		"hybridStatus=" + h.HybridStatus,
		"classicalOffered=" + h.OfferedClassical,
		"classicalNegotiated=" + h.NegotiatedClassical,
		"classicalStatus=" + h.ClassicalStatus,
		"certSignature=" + h.CertSignature,
		"hybridFinding=" + h.HybridFinding,
	}
}

func hybridSourceTokens(s HybridSource) []string {
	return []string{
		"document=" + s.Document,
		"version=" + s.Version,
		"section=" + strings.ReplaceAll(s.Section, " ", ""),
	}
}
