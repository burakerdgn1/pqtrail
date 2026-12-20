package policy

import "pqtrail/internal/jcs"

// canonicalJSON re-encodes a JSON document following RFC 8785 (JCS).
func canonicalJSON(raw []byte) ([]byte, error) {
	return jcs.Canonicalize(raw)
}
