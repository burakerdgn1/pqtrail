package fingerprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// digestRE matches a lowercase SHA-256 digest with the sha256: prefix.
var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var bareDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrUnhashable is returned when a component has no stable fingerprint.
// The error text includes a specific reason.
var ErrUnhashable = errors.New("fingerprint: unhashable component")

type unhashableError struct{ reason string }

func (e *unhashableError) Error() string { return "fingerprint: unhashable: " + e.reason }

func (e *unhashableError) Unwrap() error { return ErrUnhashable }

func unhashable(reason string) error { return &unhashableError{reason: reason} }

// normalizeDigest accepts a bare 64-hex SHA-256 or the same value with a
// sha256: prefix and returns the prefixed form.
func normalizeDigest(s, what string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", unhashable("missing " + what)
	case digestRE.MatchString(s):
		return s, nil
	case bareDigestRE.MatchString(s):
		return "sha256:" + s, nil
	default:
		return "", unhashable("malformed " + what)
	}
}

// snippetDigest reads the single pqtrail:snippet= token from additionalContext.
func snippetDigest(additionalContext string) (string, error) {
	var got string
	n := 0
	for _, tok := range strings.Fields(additionalContext) {
		rest, ok := strings.CutPrefix(tok, "pqtrail:snippet=")
		if !ok {
			continue
		}
		n++
		got = rest
	}
	if n == 0 {
		return "", unhashable("missing snippet")
	}
	if n != 1 || !digestRE.MatchString(got) {
		return "", unhashable("malformed snippet")
	}
	return got, nil
}

// certDigest reads certificateProperties.fingerprint.content.
// content may be bare hex or sha256:-prefixed. A missing fingerprint is not
// replaced by any other value.
func certDigest(certificateProperties []byte) (string, error) {
	raw := bytes.TrimSpace(certificateProperties)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", unhashable("missing certificate fingerprint")
	}
	var props struct {
		Fingerprint json.RawMessage `json:"fingerprint"`
	}
	if err := json.Unmarshal(raw, &props); err != nil || len(bytes.TrimSpace(props.Fingerprint)) == 0 || bytes.Equal(bytes.TrimSpace(props.Fingerprint), []byte("null")) {
		if err != nil {
			return "", unhashable("malformed certificate fingerprint")
		}
		return "", unhashable("missing certificate fingerprint")
	}
	var fp struct {
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(props.Fingerprint, &fp); err != nil {
		return "", unhashable("malformed certificate fingerprint")
	}
	contentRaw := bytes.TrimSpace(fp.Content)
	if len(contentRaw) == 0 || bytes.Equal(contentRaw, []byte("null")) {
		return "", unhashable("missing certificate fingerprint")
	}
	var content string
	if err := json.Unmarshal(contentRaw, &content); err != nil {
		return "", unhashable("malformed certificate fingerprint")
	}
	return normalizeDigest(content, "certificate fingerprint")
}
