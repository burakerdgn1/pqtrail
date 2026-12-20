package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"pqtrail/internal/jcs"
)

// MaxSize is the largest CBOM document Parse and Validate accept (64 MiB).
const MaxSize = 64 << 20

// ErrTooLarge is returned for documents larger than MaxSize.
var ErrTooLarge = errors.New("cbom: document exceeds size limit")

// Parse decodes a CycloneDX JSON document strictly: at most MaxSize bytes,
// a single JSON object, no trailing data, no duplicate keys, valid UTF-8.
// Members not modelled by BOM are preserved. Parse does not validate
// against the schema; use Validate for that.
func Parse(raw []byte) (*BOM, error) {
	if len(raw) > MaxSize {
		return nil, ErrTooLarge
	}
	// Canonicalizing first enforces strict JSON (duplicate keys, UTF-8,
	// trailing data) and puts numbers into their canonical form, so that
	// Parse(Marshal(b)) is stable.
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("cbom: %w", err)
	}
	if len(canon) == 0 || canon[0] != '{' {
		return nil, errors.New("cbom: document is not a JSON object")
	}
	var b BOM
	if err := json.Unmarshal(canon, &b); err != nil {
		return nil, fmt.Errorf("cbom: decode: %w", err)
	}
	return &b, nil
}

// Marshal returns the RFC 8785 canonical JSON encoding of b.
func Marshal(b *BOM) ([]byte, error) {
	if b == nil {
		return nil, errors.New("cbom: nil BOM")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("cbom: encode: %w", err)
	}
	return jcs.Canonicalize(raw)
}

// Digest returns "sha256:<hex>" of Marshal(b).
func Digest(b *BOM) (string, error) {
	out, err := Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(out)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// clone returns a deep copy of b.
func clone(b *BOM) (*BOM, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	var c BOM
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
