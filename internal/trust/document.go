package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
	"pqtrail/internal/jcs"
)

// PayloadType is the DSSE payload type of a trust document.
const PayloadType = "application/vnd.pqtrail.trust+json"

const (
	maxPayloadBytes  = 1 << 20
	maxEnvelopeBytes = 4 << 20
	maxApprovers     = 128
	maxSignatures    = 512
	maxSigBytes      = 8192
	maxVKeyBytes     = 8192
	maxTimeVKeyBytes = 4096
	maxSubjectChars  = 256
	maxKeyIDBytes    = 80

	minInitApprovers     = 3
	minUpdateApprovers   = 2
	minPreviousSigners   = 2
	minCriticalApprovers = 2
	maxMaxDays           = 90

	timeSourceType = "cosignature/v1"
)

var (
	idRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Document is one version of the trust file.
type Document struct {
	Version        int          `json:"version"`
	PreviousDigest string       `json:"previousDigest"`
	Log            Log          `json:"log"`
	TimeSources    []TimeSource `json:"timeSources"`
	Approvers      []Approver   `json:"approvers"`
	Policy         Policy       `json:"policy"`
}

// Log names the transparency log this trust file anchors.
type Log struct {
	Origin string   `json:"origin"`
	VKeys  []string `json:"vkeys"`
}

// TimeSource is a trusted source of evidence time. Type is cosignature/v1.
type TimeSource struct {
	Type string `json:"type"`
	VKey string `json:"vkey"`
}

// Approver is one person who may sign trust updates and approvals.
type Approver struct {
	ID          string `json:"id"`
	OIDC        OIDC   `json:"oidc"`
	MaxSeverity string `json:"maxSeverity"`
	Ed25519     string `json:"ed25519"`
	MLDSA65     string `json:"mldsa65"`

	ed   ed25519.PublicKey
	ml   *mldsa.PublicKey
	edID string
	mlID string
}

// OIDC is the approver's issuer and subject.
type OIDC struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Policy is the approval constraint carried by this trust version.
type Policy struct {
	CriticalApprovers int `json:"criticalApprovers"`
	MaxDays           int `json:"maxDays"`
}

// Digest returns "sha256:" + lowercase hex of sha256(payload).
func Digest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Init builds the version 1 payload. It forces version 1 and an empty
// previousDigest, and rejects fewer than three approvers.
func Init(doc Document) ([]byte, error) {
	doc.Version = 1
	doc.PreviousDigest = ""
	return Marshal(&doc)
}

// Update builds the next version from the exact canonical payload of the
// previous one. The new version needs at least two approvers.
func Update(prev []byte, doc Document) ([]byte, error) {
	p, err := Parse(prev)
	if err != nil {
		return nil, err
	}
	doc.Version = p.Version + 1
	doc.PreviousDigest = Digest(prev)
	return Marshal(&doc)
}

// Parse strictly parses a canonical trust payload.
func Parse(data []byte) (*Document, error) {
	if len(data) == 0 || len(data) > maxPayloadBytes {
		return nil, fmt.Errorf("%w: payload size", ErrMalformed)
	}
	canon, err := jcs.Canonicalize(data)
	if err != nil || !bytes.Equal(canon, data) {
		return nil, fmt.Errorf("%w: payload is not canonical", ErrMalformed)
	}
	var doc Document
	if err := json.Unmarshal(data, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	encoded, err := encode(&doc)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(encoded, data) {
		return nil, fmt.Errorf("%w: payload does not round-trip", ErrMalformed)
	}
	if err := validate(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// Marshal validates doc and returns its canonical payload bytes.
func Marshal(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("%w: nil document", ErrMalformed)
	}
	cp := *doc
	// A nil base stays nil when nothing is appended, so empty slices are copied
	// onto a non-nil empty slice. Nil timeSources becomes [] on output.
	cp.Log.VKeys = append([]string{}, doc.Log.VKeys...)
	cp.TimeSources = append([]TimeSource{}, doc.TimeSources...)
	cp.Approvers = append([]Approver{}, doc.Approvers...)
	if err := validate(&cp); err != nil {
		return nil, err
	}
	return encode(&cp)
}

func encode(doc *Document) ([]byte, error) {
	raw, err := json.Marshal(doc, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return canon, nil
}

func validate(doc *Document) error {
	if doc.Version < 1 {
		return fmt.Errorf("%w: version", ErrMalformed)
	}
	switch {
	case doc.Version == 1 && doc.PreviousDigest != "":
		return fmt.Errorf("%w: previousDigest", ErrMalformed)
	case doc.Version > 1 && !digestRE.MatchString(doc.PreviousDigest):
		return fmt.Errorf("%w: previousDigest", ErrMalformed)
	}
	minApprovers := minUpdateApprovers
	if doc.Version == 1 {
		minApprovers = minInitApprovers
	}
	if len(doc.Approvers) < minApprovers {
		return fmt.Errorf("%w: version %d has %d approvers", ErrTooFewApprovers, doc.Version, len(doc.Approvers))
	}
	if len(doc.Approvers) > maxApprovers {
		return fmt.Errorf("%w: too many approvers", ErrMalformed)
	}
	if err := validateLog(doc.Log); err != nil {
		return err
	}
	if err := validateTimeSources(doc.TimeSources); err != nil {
		return err
	}
	if err := validateApprovers(doc.Approvers); err != nil {
		return err
	}
	return validatePolicy(doc.Policy, len(doc.Approvers))
}

func validateLog(l Log) error {
	if l.Origin == "" || strings.ContainsAny(l.Origin, " \t\n+") {
		return fmt.Errorf("%w: log origin", ErrMalformed)
	}
	if len(l.VKeys) == 0 {
		return fmt.Errorf("%w: log vkeys", ErrMalformed)
	}
	seen := make(map[string]struct{}, len(l.VKeys))
	for _, v := range l.VKeys {
		if n := len(v); n < 1 || n > maxVKeyBytes {
			return fmt.Errorf("%w: log vkey length", ErrMalformed)
		}
		if _, ok := seen[v]; ok {
			return fmt.Errorf("%w: duplicate log vkey", ErrMalformed)
		}
		seen[v] = struct{}{}
	}
	return nil
}

func validateTimeSources(ts []TimeSource) error {
	if ts == nil {
		return fmt.Errorf("%w: timeSources", ErrMalformed)
	}
	seen := make(map[string]struct{}, len(ts))
	for _, s := range ts {
		if s.Type != timeSourceType {
			return fmt.Errorf("%w: time source type", ErrMalformed)
		}
		if n := len(s.VKey); n < 1 || n > maxTimeVKeyBytes {
			return fmt.Errorf("%w: time source vkey length", ErrMalformed)
		}
		if _, ok := seen[s.VKey]; ok {
			return fmt.Errorf("%w: duplicate time source", ErrMalformed)
		}
		seen[s.VKey] = struct{}{}
	}
	return nil
}

func validateApprovers(approvers []Approver) error {
	ids := make(map[string]struct{}, len(approvers))
	idents := make(map[ident]struct{}, len(approvers))
	eds := make(map[[ed25519.PublicKeySize]byte]struct{}, len(approvers))
	mls := make(map[string]struct{}, len(approvers))
	for i := range approvers {
		a := &approvers[i]
		if !idRE.MatchString(a.ID) {
			return fmt.Errorf("%w: approver id", ErrMalformed)
		}
		if !validIssuer(a.OIDC.Issuer) {
			return fmt.Errorf("%w: oidc issuer", ErrMalformed)
		}
		n := utf8.RuneCountInString(a.OIDC.Subject)
		if !utf8.ValidString(a.OIDC.Subject) || n < 1 || n > maxSubjectChars {
			return fmt.Errorf("%w: oidc subject", ErrMalformed)
		}
		if !validSeverity(a.MaxSeverity) {
			return fmt.Errorf("%w: maxSeverity", ErrMalformed)
		}
		if err := a.decodeKeys(); err != nil {
			return err
		}
		if _, ok := ids[a.ID]; ok {
			return fmt.Errorf("%w: approver id", ErrDuplicateIdentity)
		}
		ids[a.ID] = struct{}{}
		id := ident{issuer: a.OIDC.Issuer, subject: a.OIDC.Subject}
		if _, ok := idents[id]; ok {
			return fmt.Errorf("%w: oidc subject", ErrDuplicateIdentity)
		}
		idents[id] = struct{}{}
		var edKey [ed25519.PublicKeySize]byte
		copy(edKey[:], a.ed)
		if _, ok := eds[edKey]; ok {
			return fmt.Errorf("%w: ed25519", ErrDuplicateKey)
		}
		eds[edKey] = struct{}{}
		mlKey := string(a.ml.Bytes())
		if _, ok := mls[mlKey]; ok {
			return fmt.Errorf("%w: mldsa65", ErrDuplicateKey)
		}
		mls[mlKey] = struct{}{}
	}
	return nil
}

type ident struct {
	issuer  string
	subject string
}

func (a *Approver) decodeKeys() error {
	raw, err := base64.StdEncoding.Strict().DecodeString(a.Ed25519)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key", ErrMalformed)
	}
	a.ed = append(ed25519.PublicKey(nil), raw...)
	a.edID = evidence.KeyIDEd25519(a.ed)

	raw, err = base64.StdEncoding.Strict().DecodeString(a.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: mldsa65 public key", ErrMalformed)
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return fmt.Errorf("%w: mldsa65 public key", ErrMalformed)
	}
	a.ml = ml
	a.mlID = evidence.KeyIDMLDSA65(ml)
	return nil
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

func validSeverity(s string) bool {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return true
	default:
		return false
	}
}

func validatePolicy(p Policy, nApprovers int) error {
	if p.CriticalApprovers < minCriticalApprovers || p.CriticalApprovers > nApprovers {
		return fmt.Errorf("%w: criticalApprovers", ErrBadPolicy)
	}
	if p.MaxDays < 1 || p.MaxDays > maxMaxDays {
		return fmt.Errorf("%w: maxDays", ErrBadPolicy)
	}
	return nil
}
