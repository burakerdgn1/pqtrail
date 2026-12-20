package keyfiles

import (
	"bytes"
	"encoding/base64"
	"strings"
)

const (
	maxBlocks   = 10_000 // PEM blocks and SSH key lines per file
	maxLabelLen = 64
)

var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = []byte("-----END ")
	pemDash  = []byte("-----")
)

// lineCounter maps increasing offsets to 1-based line numbers in one pass.
type lineCounter struct {
	data      []byte
	pos, line int
}

func newLines(data []byte) *lineCounter { return &lineCounter{data: data, line: 1} }

func (l *lineCounter) at(off int) int {
	l.line += bytes.Count(l.data[l.pos:off], []byte{'\n'})
	l.pos = off
	return l.line
}

// pemLabel reads the label after a BEGIN marker; n is the length up to and
// including the closing dashes.
func pemLabel(b []byte) (label string, n int, ok bool) {
	w := b[:min(len(b), maxLabelLen+len(pemDash))]
	i := bytes.Index(w, pemDash)
	if i <= 0 {
		return "", 0, false
	}
	for _, c := range w[:i] {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != ' ' {
			return "", 0, false
		}
	}
	return string(w[:i]), i + len(pemDash), true
}

// pemBlocks reads every PEM block in data. Blocks may be indented, commented
// or quoted (YAML, JSON and source code string literals).
func (c *collector) pemBlocks(data []byte) {
	lines := newLines(data)
	blocks := 0
	for pos := 0; ; {
		i := bytes.Index(data[pos:], pemBegin)
		if i < 0 {
			return
		}
		begin := pos + i
		pos = begin + len(pemBegin)
		label, n, ok := pemLabel(data[pos:])
		if !ok {
			continue // "-----BEGIN %s-----" and the like
		}
		if blocks++; blocks > maxBlocks || c.full() {
			c.issue(issueLimit)
			return
		}
		pos += n
		seg := data[pos:]
		if j := bytes.Index(seg, pemBegin); j >= 0 {
			seg = seg[:j]
		}
		c.line = lines.at(begin)
		e := bytes.Index(seg, []byte(string(pemEnd)+label+string(pemDash)))
		if e < 0 {
			c.issue(damaged(seg))
			continue
		}
		body := seg[:e]
		pos += e
		c.pemBlock(label, body, linePrefix(data[:begin]))
	}
}

// damaged tells a cut-off key from a marker that is merely mentioned.
func damaged(seg []byte) string {
	run := 0
	for _, ch := range seg[:min(len(seg), 4096)] {
		if !isBase64(ch) {
			run = 0
		} else if run++; run >= 40 {
			return issueMalformed
		}
	}
	return issueMarker
}

// linePrefix returns the comment or indentation in front of the marker.
func linePrefix(before []byte) string {
	if len(before) > 64 {
		before = before[len(before)-64:]
	}
	p := before[bytes.LastIndexByte(before, '\n')+1:]
	if bytes.ContainsAny(p, "\"'`") {
		return "" // a string literal, see pemText
	}
	for _, ch := range p {
		if isBase64(ch) && ch != '/' && ch != '+' {
			return ""
		}
	}
	return strings.TrimSpace(string(p))
}

// pemText returns the lines of a PEM body without comment prefix and string
// literal syntax.
func pemText(body []byte, prefix string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(string(body), isNewline) {
		l = strings.TrimSpace(l)
		if prefix != "" {
			l = strings.TrimSpace(strings.TrimPrefix(l, prefix))
		}
		if i := strings.IndexAny(l, "\"'`"); i >= 0 {
			// "MII..." + : keep what is inside (or in front of) the quotes.
			in := l[i+1:]
			if strings.Trim(l[:i], " +,(;") != "" {
				in = l[:i]
			} else if j := strings.IndexByte(in, l[i]); j >= 0 {
				in = in[:j]
			} else if strings.Trim(in, " +,;)") == "" {
				in = "" // the quote closes the marker's own literal
			}
			l = in
		}
		if strings.Contains(l, `\`) {
			l = unescape.Replace(l)
		}
		for _, p := range strings.FieldsFunc(l, isNewline) {
			if p = strings.TrimSpace(strings.TrimSuffix(p, `\`)); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// unescape handles \n in string literals, also escaped twice, and JSON's \/.
var unescape = strings.NewReplacer(`\\n`, "\n", `\\r`, "\n", `\\t`, "\n", `\n`, "\n", `\r`, "\n", `\t`, "\n", `\/`, "/")

func isNewline(r rune) bool { return r == '\n' || r == '\r' }

func (c *collector) pemBlock(label string, body []byte, prefix string) {
	c.prefix = "pem"
	var b64 strings.Builder
	dek, encrypted := "", false
	for _, l := range pemText(body, prefix) {
		if name, value, ok := strings.Cut(l, ":"); ok { // RFC 1421 header
			switch name {
			case "DEK-Info":
				dek = value
			case "Proc-Type":
				encrypted = strings.Contains(value, "ENCRYPTED")
			}
			continue
		}
		b64.WriteString(strings.Join(strings.Fields(l), ""))
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b64.String(), "="))
	if strings.HasPrefix(label, "PGP ") || strings.HasPrefix(label, "SSH2 ") {
		c.issue(issueUnsupported) // armour with checksum, not PEM
		return
	}
	if err != nil || len(raw) == 0 {
		c.issue(damaged(body))
		return
	}
	switch {
	case dek != "" || encrypted:
		c.legacyPEM(dek)
		return
	case label == "OPENSSH PRIVATE KEY":
		if r := c.opensshPrivate(raw); r != "" {
			c.issue(r)
		}
		return
	case label == "EC PARAMETERS":
		return // precedes "EC PRIVATE KEY", which repeats the curve
	}
	t, rest, err := der.next(raw)
	if err != nil {
		if r := c.berPKCS12(raw); r != "" {
			c.issue(r)
		}
		return
	}
	if r := c.object(t, label); r != "" {
		if r == notASN1 {
			r = issueMalformed
		}
		c.issue(r)
	} else if len(rest) > 0 && label != "TRUSTED CERTIFICATE" {
		c.issue(issueMalformed)
	}
}

// berPKCS12 reads data that is not DER as a BER encoded PFX.
func (c *collector) berPKCS12(raw []byte) string {
	t, _, err := ber.next(raw)
	if err != nil {
		return issueMalformed
	}
	k, err := ber.seq(t)
	if err != nil || len(k) < 2 {
		return issueMalformed
	}
	if !isInt(k[0], 3) || !k[1].isSeq() {
		return issueUnsupported
	}
	return c.pkcs12(t.raw)
}
