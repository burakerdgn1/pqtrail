package keyfiles

import (
	"bytes"
	"encoding/base64"
	"strings"
)

const opensshMagic = "openssh-key-v1\x00"

const maxSSHKeys = 256

func (r *cursor) str() []byte { return r.take(r.u32()) }

// opensshPrivate reads the clear header of an OpenSSH private key: cipher, KDF
// and the public keys. The private section is never looked at, encrypted or
// not.
func (c *collector) opensshPrivate(b []byte) string {
	const format = "openssh"
	if !bytes.HasPrefix(b, []byte(opensshMagic)) {
		return issueMalformed
	}
	r := &cursor{b: b[len(opensshMagic):]}
	cipherName, kdfName, kdfOpts, n := string(r.str()), string(r.str()), r.str(), r.u32()
	if r.bad || n < 1 {
		return issueMalformed
	}
	if n > maxSSHKeys {
		return issueLimit
	}
	var pubs [][]byte
	for range n {
		pubs = append(pubs, r.str())
	}
	r.str() // private section
	if r.bad {
		return issueMalformed
	}
	var p *protection
	if cipherName != "none" {
		p = &protection{}
		kdf := unknownAlg("kdf", "", whyUnknownName)
		if kdfName == "bcrypt" {
			kdf = kdfAlg("bcrypt")
			o := &cursor{b: kdfOpts}
			o.str() // salt
			if rounds := o.u32(); !o.bad {
				p.tokens = []string{"kdf-iterations=" + itoa(rounds)}
			}
		}
		c.addAlg(kdf, format+".kdf", p.tokens...)
		p.cipherRef = c.addAlg(sshCipher(cipherName), format+".encryption")
	}
	reason := ""
	for _, pub := range pubs {
		k, ok := sshPublic(pub)
		if !ok {
			reason = issueMalformed
			continue
		}
		k.kind = "private-key"
		c.addKey(k, format, p)
	}
	return reason
}

// sshCipher maps OpenSSH cipher names.
func sshCipher(name string) alg {
	canon := map[string]string{
		"3des-cbc":   "DES-EDE3-CBC",
		"aes128-cbc": "AES-128-CBC", "aes192-cbc": "AES-192-CBC", "aes256-cbc": "AES-256-CBC",
		"aes128-ctr": "AES-128-CTR", "aes192-ctr": "AES-192-CTR", "aes256-ctr": "AES-256-CTR",
		"aes128-gcm@openssh.com": "AES-128-GCM", "aes256-gcm@openssh.com": "AES-256-GCM",
		"chacha20-poly1305@openssh.com": "ChaCha20-Poly1305",
	}[name]
	if a, ok := cipherAlg(canon); ok {
		return a
	}
	return unknownAlg("unknown", "", whyUnknownName)
}

// sshCurves maps the curve names of RFC 5656 to OIDs.
var sshCurves = map[string]string{
	"nistp256": "1.2.840.10045.3.1.7",
	"nistp384": "1.3.132.0.34",
	"nistp521": "1.3.132.0.35",
}

// sshPublic reads an SSH public key blob and converts it to
// SubjectPublicKeyInfo, so that fingerprints agree with other formats.
func sshPublic(b []byte) (keyAsset, bool) {
	r := &cursor{b: b}
	k := keyAsset{kind: "public-key"}
	typ := string(r.str())
	switch typ {
	case "ssh-rsa":
		e, n := trimZeros(r.str()), trimZeros(r.str())
		if r.bad || len(n) == 0 || len(e) == 0 {
			return k, false
		}
		k.size = bitLen(n)
		k.alg, k.spki = rsaKeyAlg(oidRSA, k.size), rsaSPKI(rsaAlgID, n, e)
	case "ssh-dss":
		p, q, g, y := r.str(), r.str(), r.str(), r.str()
		if r.bad || len(trimZeros(p)) == 0 {
			return k, false
		}
		k.size = bitLen(trimZeros(p))
		k.alg = ffAlg("DSA", "signature", "DSA", k.size)
		k.spki = derSeq(derSeq(derOID(oidDSA), derSeq(derUint(p), derUint(q), derUint(g))), derBits(derUint(y)))
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		pk := r.str()
		if r.bad || len(pk) != 32 {
			return k, false
		}
		k.alg, k.size = okpAlgs[oidEd25519], okpBits[oidEd25519]
		k.spki = derSeq(derSeq(derOID(oidEd25519)), derBits(pk))
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com":
		name, point := string(r.str()), r.str()
		o, ok := sshCurves[name]
		if r.bad || !ok || !strings.Contains(typ, name) || len(point) == 0 {
			return k, false
		}
		c := curves[o]
		k.alg, k.size = ecAlg(c, false), c.bits
		k.spki = derSeq(derSeq(derOID(oidEC), derOID(o)), derBits(point))
	default:
		k.alg = unknownAlg("signature", "", whyUnknownName)
		return k, !r.bad && typ != ""
	}
	return k, true
}

var sshTypes = []string{
	"ssh-rsa", "ssh-dss", "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
	"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
}

// sshPublicLines finds "<type> AAAA..." (id_*.pub, authorized_keys,
// known_hosts, configuration files).
func (c *collector) sshPublicLines(data []byte, lines *lineCounter) {
	needle := []byte(" AAAA")
	for pos, found := 0, 0; ; {
		i := bytes.Index(data[pos:], needle)
		if i < 0 || c.full() {
			return
		}
		at := pos + i
		start := at + 1
		end := start
		for end < len(data) && isBase64(data[end]) {
			end++
		}
		pos = end
		typ := ""
		for _, t := range sshTypes {
			if bytes.HasSuffix(data[:at], []byte(t)) && !wordBefore(data[:at-len(t)]) {
				typ = t
			}
		}
		if typ == "" {
			continue
		}
		if found++; found > maxBlocks {
			c.issue(issueLimit)
			return
		}
		c.line = lines.at(at)
		blob, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(string(data[start:end]), "="))
		k, ok := sshPublic(blob)
		if err != nil || !ok || !bytes.HasPrefix(blob[4:], []byte(typ)) {
			c.issue(issueMarker)
			continue
		}
		c.addKey(k, "openssh", nil)
	}
}

// wordBefore reports whether a longer SSH type name ends here ("sk-ssh-...").
func wordBefore(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	ch := b[len(b)-1]
	return ch == '-' || ch == '@' || ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
}

func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}
