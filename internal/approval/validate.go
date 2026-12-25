package approval

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxReasonRunes = 500

var (
	idRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	useIDRE  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type validateOpts struct {
	fillVersion         bool
	deadlineAsMalformed bool
}

func severityRank(s string) (int, bool) {
	switch s {
	case "info":
		return 0, true
	case "low":
		return 1, true
	case "medium":
		return 2, true
	case "high":
		return 3, true
	case "critical":
		return 4, true
	default:
		return 0, false
	}
}

func validSeverity(s string) bool {
	_, ok := severityRank(s)
	return ok
}

// covers reports whether an approver whose maximum severity is maxSeverity
// may act on severity. Higher ranks cover lower ones.
func covers(maxSeverity, severity string) bool {
	maxRank, okMax := severityRank(maxSeverity)
	rank, ok := severityRank(severity)
	return okMax && ok && maxRank >= rank
}

func parseCivil(s string) (time.Time, error) {
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("%w: date %q", ErrMalformed, s)
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Format("2006-01-02") != s {
		return time.Time{}, fmt.Errorf("%w: date %q", ErrMalformed, s)
	}
	return t, nil
}

func windowDays(issued, expires time.Time) int {
	return int(expires.Sub(issued) / (24 * time.Hour))
}

func validIssuer(s string) bool {
	if !strings.HasPrefix(s, "https://") || strings.Contains(s, "#") || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func validPersonSubject(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 256 {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7F || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func validTarget(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 256 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7F || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validReason(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: reason", ErrMalformed)
	}
	n := 0
	for _, r := range s {
		if r < 0x20 {
			return fmt.Errorf("%w: reason", ErrMalformed)
		}
		n++
	}
	if n < 1 || n > maxReasonRunes {
		return fmt.Errorf("%w: reason", ErrMalformed)
	}
	return nil
}

func validIdentity(id Identity) error {
	if !idRE.MatchString(id.ID) {
		return fmt.Errorf("%w: id", ErrMalformed)
	}
	if !validIssuer(id.Issuer) {
		return fmt.Errorf("%w: issuer", ErrMalformed)
	}
	if !validPersonSubject(id.Subject) {
		return fmt.Errorf("%w: subject", ErrMalformed)
	}
	return nil
}

func validateAction(a *Action) error {
	if a == nil {
		return fmt.Errorf("%w: action", ErrMalformed)
	}
	if !idRE.MatchString(a.Type) {
		return fmt.Errorf("%w: action type", ErrMalformed)
	}
	if !digestRE.MatchString(a.ParametersDigest) {
		return fmt.Errorf("%w: parametersDigest", ErrMalformed)
	}
	if !validTarget(a.Target) {
		return fmt.Errorf("%w: action target", ErrMalformed)
	}
	return nil
}

func validateRequest(r *Request, opt validateOpts) error {
	if r == nil {
		return fmt.Errorf("%w: nil request", ErrMalformed)
	}
	if opt.fillVersion && r.Version == "" {
		r.Version = VersionRequest
	}
	if r.Version != VersionRequest {
		return fmt.Errorf("%w: version", ErrMalformed)
	}
	switch r.Kind {
	case KindRiskAcceptance:
		if r.Action != nil || !digestRE.MatchString(r.Fingerprint) {
			return fmt.Errorf("%w: risk-acceptance", ErrMalformed)
		}
	case KindAction:
		if r.Fingerprint != "" || r.Action == nil {
			return fmt.Errorf("%w: action", ErrMalformed)
		}
		if err := validateAction(r.Action); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: kind", ErrMalformed)
	}
	if !validSeverity(r.Severity) {
		return fmt.Errorf("%w: severity", ErrMalformed)
	}
	issued, err := parseCivil(r.Issued)
	if err != nil {
		return err
	}
	expires, err := parseCivil(r.Expires)
	if err != nil {
		return err
	}
	if expires.Before(issued) {
		return fmt.Errorf("%w: expires before issued", ErrMalformed)
	}
	if r.Deadline != "" {
		deadline, err := parseCivil(r.Deadline)
		if err != nil {
			return err
		}
		if opt.deadlineAsMalformed && expires.After(deadline) {
			return fmt.Errorf("%w: deadline", ErrMalformed)
		}
	}
	if err := validReason(r.Reason); err != nil {
		return err
	}
	if !digestRE.MatchString(r.TrustDigest) {
		return fmt.Errorf("%w: trustDigest", ErrMalformed)
	}
	return validIdentity(r.Requester)
}

func validateApprovalFields(version, want, requestDigest, trustDigest string, who Identity) error {
	if version != want {
		return fmt.Errorf("%w: version", ErrMalformed)
	}
	if !digestRE.MatchString(requestDigest) || !digestRE.MatchString(trustDigest) {
		return fmt.Errorf("%w: digest", ErrMalformed)
	}
	return validIdentity(who)
}

func validateConsumption(c *Consumption, opt validateOpts) error {
	if c == nil {
		return fmt.Errorf("%w: nil consumption", ErrMalformed)
	}
	if opt.fillVersion && c.Version == "" {
		c.Version = VersionConsumption
		if c.UseID != "" {
			c.Version = VersionConsumptionV02
		}
	}
	switch c.Version {
	case VersionConsumption:
		if c.UseID != "" {
			return fmt.Errorf("%w: useID in %s", ErrMalformed, c.Version)
		}
	case VersionConsumptionV02:
		if !useIDRE.MatchString(c.UseID) {
			return fmt.Errorf("%w: useID", ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: version", ErrMalformed)
	}
	if !digestRE.MatchString(c.RequestDigest) || !digestRE.MatchString(c.ParametersDigest) || !digestRE.MatchString(c.TrustDigest) {
		return fmt.Errorf("%w: digest", ErrMalformed)
	}
	return nil
}
