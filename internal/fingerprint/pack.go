package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ErrPolicyContent is the stable code when the policy bytes the verifier
// holds do not hash to the digest recorded in the package. CLI and WASM
// both return this and do not evaluate decisions.
var ErrPolicyContent = errors.New("fingerprint: policy content mismatch")

// packPathRE is the same path restriction policy.manifestDigest uses, so the
// manifest keys need no JSON escaping and sort the same in byte and UTF-16 order.
var packPathRE = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// PackDigest is the sha256 of the JCS manifest of every file.
// files maps a bundle-relative path to its bytes. The result is
// "sha256:" + hex, the same value policy.Bundle.Digest stores in a package.
func PackDigest(files map[string][]byte) (string, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if !packPathRE.MatchString(p) {
			return "", fmt.Errorf("unsupported file name in policy bundle: %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var m bytes.Buffer
	m.WriteByte('{')
	for i, p := range paths {
		if i > 0 {
			m.WriteByte(',')
		}
		sum := sha256.Sum256(files[p])
		m.WriteByte('"')
		m.WriteString(p)
		m.WriteString(`":"`)
		m.WriteString(hex.EncodeToString(sum[:]))
		m.WriteByte('"')
	}
	m.WriteByte('}')
	sum := sha256.Sum256(m.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// MatchPolicy reports ErrPolicyContent when recorded is not the digest of
// the verifier's pack. keyed maps "<pack>/<filename>" to bytes, the same
// keys ContentHash reads. A mismatch is returned before any fingerprint is
// recomputed, so two verifiers cannot accept different decisions.
func MatchPolicy(pack string, keyed map[string][]byte, recorded string) error {
	if pack == "" || strings.Contains(pack, "/") || strings.Contains(pack, `\`) {
		return fmt.Errorf("%w: policy name", ErrPolicyContent)
	}
	prefix := pack + "/"
	files := make(map[string][]byte, len(keyed))
	for k, b := range keyed {
		rel, ok := strings.CutPrefix(k, prefix)
		if !ok || rel == "" || strings.Contains(rel, "/") {
			return fmt.Errorf("%w: policy file key", ErrPolicyContent)
		}
		files[rel] = b
	}
	if len(files) == 0 {
		return fmt.Errorf("%w: no policy files", ErrPolicyContent)
	}
	got, err := PackDigest(files)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPolicyContent, err)
	}
	if got != recorded {
		return ErrPolicyContent
	}
	return nil
}
