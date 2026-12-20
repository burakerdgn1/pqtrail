package keyfiles

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
)

// MaxDataBytes is the largest input ScanBytes accepts.
const MaxDataBytes = 64 << 20

// ScanError lists why (parts of) a file could not be read. It never contains
// file content. Reasons is sorted and drawn from: malformed, unsupported,
// partial, marker, unrecognized, limit, tooLarge.
type ScanError struct {
	Location string
	Reasons  []string
}

func (e *ScanError) Error() string {
	return fmt.Sprintf("keyfiles: %q: %s", e.Location, strings.Join(e.Reasons, ", "))
}

const reasonTooLarge = "tooLarge"

// keyExts and keyNames are only a hint: a file named like this in which
// nothing is found is reported as unrecognized instead of being ignored.
var (
	keyExts = []string{
		".pem", ".crt", ".cer", ".cert", ".der", ".key", ".p12", ".pfx", ".jks", ".jceks", ".keystore",
		".truststore", ".ks", ".csr", ".p10", ".p8", ".pk8", ".pub", ".p7b", ".p7c", ".ppk", ".bks", ".spc",
	}
	keyNames = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "cacerts", "keystore", "truststore"}
)

func namedLikeKey(location string) bool {
	base := strings.ToLower(path.Base(location))
	return slices.Contains(keyNames, base) || slices.Contains(keyExts, path.Ext(base))
}

// ScanBytes returns the certificates, keys and containers in data, in
// normalised form. location is used as given for every occurrence
// ("unknown" if it is empty).
//
// Content that is not (or not completely) readable is reported as a *ScanError;
// the returned components are valid also when the error is not nil. Data that
// has nothing to do with keys gives nil, nil. data is not retained or changed.
func ScanBytes(location string, data []byte) ([]cbom.Component, error) {
	location = validLocation(location)
	c := &collector{loc: location}
	if len(data) > MaxDataBytes {
		return nil, &ScanError{Location: location, Reasons: []string{reasonTooLarge}}
	}
	c.scan(data)
	comps := c.normalized()
	if len(comps) == 0 && len(c.issues) == 0 && namedLikeKey(location) && !harmlessPEM(data) {
		c.issue(issueUnrecognized)
	}
	if len(c.issues) > 0 {
		slices.Sort(c.issues)
		return comps, &ScanError{Location: location, Reasons: c.issues}
	}
	return comps, nil
}

// harmlessPEM reports a file of EC PARAMETERS only.
func harmlessPEM(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN EC PARAMETERS-----"))
}

func (c *collector) scan(data []byte) {
	if isKeystore(data) {
		if r := c.keystore(data); r != "" {
			c.issue(r)
		}
		return
	}
	if c.binary(data) {
		return
	}
	if bytes.Contains(data, pemBegin) {
		c.pemBlocks(data)
	}
	c.prefix = "ssh"
	c.sshPublicLines(data, newLines(data))
}

// binary reads a file that starts with a DER or BER object (or several in a
// row). It reports whether the file was recognised as ASN.1.
func (c *collector) binary(data []byte) bool {
	if len(data) < 2 || data[0] != 0x30 {
		return false
	}
	c.prefix, c.line = "der", 0
	t, rest, err := der.next(data)
	if err != nil {
		if data[1] == 0x80 || isPFXStart(data) { // BER
			if r := c.berPKCS12(data); r != "" {
				c.issue(r)
			}
			return true
		}
		if truncatedDER(data) {
			c.issue(issueMalformed)
			return true
		}
		return false
	}
	for n := 0; ; n++ {
		reason := c.object(t, "")
		if reason == notASN1 || reason == issueUnsupported && len(rest) > 0 {
			if n > 0 {
				c.issue(issueMalformed)
			}
			return n > 0
		}
		if reason != "" {
			c.issue(reason)
		}
		rest = bytes.TrimLeft(rest, "\r\n\x00")
		if len(rest) == 0 {
			return true
		}
		if n == maxBlocks || c.full() {
			c.issue(issueLimit)
			return true
		}
		if t, rest, err = der.next(rest); err != nil {
			c.issue(issueMalformed) // trailing data
			return true
		}
	}
}

// isPFXStart recognises SEQUENCE { INTEGER 3, ... in any length form.
func isPFXStart(b []byte) bool {
	i := 2
	if b[1]&0x80 != 0 {
		i += int(b[1] & 0x7f)
	}
	return len(b) > i+3 && bytes.Equal(b[i:i+3], []byte{2, 1, 3})
}

// truncatedDER recognises the first bytes of a certificate or key whose end is
// missing: a long SEQUENCE that starts with a long SEQUENCE or a version.
func truncatedDER(b []byte) bool {
	if len(b) < 7 || b[1] != 0x81 && b[1] != 0x82 && b[1] != 0x83 {
		return false
	}
	in := b[2+int(b[1]&0x7f):]
	return len(in) >= 2 && (in[0] == 0x30 && (in[1] == 0x81 || in[1] == 0x82) || in[0] == 0x02 && in[1] == 0x01)
}

// reasonsOf extracts the reasons of a ScanBytes error.
func reasonsOf(err error) []string {
	var se *ScanError
	if errors.As(err, &se) {
		return se.Reasons
	}
	return nil
}
