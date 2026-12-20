package playbook

import (
	"regexp"
	"strings"
)

var rsaSigName = regexp.MustCompile(`(?i)(RSASSA|RSA-PSS|RSA-SHA|SHA[0-9]*withRSA|RS(256|384|512)|PS(256|384|512)|(^|[^A-Z0-9])RSA([^A-Z0-9]|$))`)

// Match returns the playbook for finding, if one exists. An unmatched
// finding yields (nil, false). Match does not invent steps.
func Match(finding Finding, books []Playbook) (*Playbook, bool) {
	if finding.RuleID == "" || len(books) == 0 {
		return nil, false
	}
	var hit *Playbook
	for i := range books {
		p := &books[i]
		if !coversRule(p, finding.RuleID) {
			continue
		}
		if p.Match.RSASignature && !isRSASignature(finding) {
			continue
		}
		if hit != nil {
			// Two playbooks covering the same finding is a catalogue
			// error; leave the finding unmatched rather than pick one.
			return nil, false
		}
		hit = p
	}
	if hit == nil {
		return nil, false
	}
	return hit, true
}

func coversRule(p *Playbook, ruleID string) bool {
	for _, id := range p.RuleIDs {
		if id == ruleID {
			return true
		}
	}
	return false
}

func isRSASignature(f Finding) bool {
	family := strings.ToUpper(strings.TrimSpace(f.Family))
	switch family {
	case "RSASSA-PKCS1", "RSASSA-PSS", "RSA":
		if f.Primitive == "" || strings.EqualFold(f.Primitive, "signature") {
			return true
		}
	}
	if strings.EqualFold(f.Primitive, "signature") && rsaSigName.MatchString(f.AssetName) {
		return true
	}
	if f.Primitive == "" && f.Family == "" && rsaSigName.MatchString(f.AssetName) {
		return true
	}
	return false
}
