package measure

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

// The oracle is an independent reading of the generated fixtures. It sees only
// the Input, like a scanner, and uses the standard library to find out what
// the files, images and servers really contain. If it agrees with the
// hand-written expectations, the generator did what the recipe says and the
// expectation describes the bytes. It knows only what the corpora need and is
// no substitute for a scanner.

type finding struct {
	item Item
	sum  string // distinguishes certificates of the same kind
}

type oracle struct {
	found   []finding
	skipped []string
}

func (o *oracle) add(loc string, line int, kind, name, prim, res string) {
	it := Item{Location: loc, Line: line, Kind: kind, Name: name, Primitive: prim, Resolution: res}
	for _, f := range o.found {
		if f.item == it && kind == KindAlgorithm {
			return
		}
	}
	o.found = append(o.found, finding{item: it})
}

func (o *oracle) alg(loc string, line int, a named) {
	res := "resolved"
	if a.name == "UNRESOLVED" {
		res = "unresolved"
	}
	o.add(loc, line, KindAlgorithm, a.name, a.prim, res)
}

type named struct{ name, prim string }

type algID struct {
	OID    asn1.ObjectIdentifier
	Params asn1.RawValue `asn1:"optional"`
}

// Identifiers as published in the RFCs and by NIST, independent of keys.go.
var rawKeyOIDs = map[string]named{
	"2.16.840.1.101.3.4.4.1": {"ML-KEM-512", "kem"}, "2.16.840.1.101.3.4.4.2": {"ML-KEM-768", "kem"}, "2.16.840.1.101.3.4.4.3": {"ML-KEM-1024", "kem"},
	"2.16.840.1.101.3.4.3.20": {"SLH-DSA-SHA2-128s", "signature"}, "2.16.840.1.101.3.4.3.25": {"SLH-DSA-SHA2-256f", "signature"},
	"1.3.101.111": {"X448", "key-agree"}, "1.3.101.113": {"Ed448", "signature"},
}

func stdKey(k any) (named, bool) {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return named{fmt.Sprintf("RSA-%d", k.N.BitLen()), "pke"}, true
	case *ecdsa.PublicKey:
		return named{"ECDSA-" + k.Params().Name, "signature"}, true
	case ed25519.PublicKey:
		return named{"Ed25519", "signature"}, true
	case *ecdh.PublicKey:
		return named{fmt.Sprint(k.Curve()), "key-agree"}, true
	case *mldsa.PublicKey:
		return named{k.Parameters().String(), "signature"}, true
	case interface{ Public() crypto.PublicKey }:
		return stdKey(k.Public())
	}
	return named{}, false
}

func rawKey(a algID) named {
	if n, ok := rawKeyOIDs[a.OID.String()]; ok {
		return n
	}
	var curve asn1.ObjectIdentifier
	if a.OID.String() == "1.2.840.10045.2.1" {
		if _, err := asn1.Unmarshal(a.Params.FullBytes, &curve); err == nil && curve.String() == "1.3.132.0.10" {
			return named{"ECDSA-secp256k1", "signature"}
		}
	}
	return named{"UNRESOLVED", "unknown"}
}

var stdSigs = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA: "RSASSA-PKCS1-MD5", x509.SHA1WithRSA: "RSASSA-PKCS1-SHA-1", x509.SHA256WithRSA: "RSASSA-PKCS1-SHA-256",
	x509.SHA384WithRSA: "RSASSA-PKCS1-SHA-384", x509.SHA512WithRSA: "RSASSA-PKCS1-SHA-512", x509.SHA256WithRSAPSS: "RSA-PSS-SHA-256",
	x509.ECDSAWithSHA1: "ECDSA-SHA-1", x509.ECDSAWithSHA256: "ECDSA-SHA-256", x509.ECDSAWithSHA384: "ECDSA-SHA-384", x509.ECDSAWithSHA512: "ECDSA-SHA-512",
	x509.PureEd25519: "Ed25519", x509.MLDSA44: "ML-DSA-44", x509.MLDSA65: "ML-DSA-65", x509.MLDSA87: "ML-DSA-87",
}

func (o *oracle) cert(loc string, line int, der []byte) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	sig := named{stdSigs[c.SignatureAlgorithm], "signature"}
	if sig.name == "" {
		var raw struct {
			TBS asn1.RawValue
			Alg algID
			Sig asn1.BitString
		}
		if _, err := asn1.Unmarshal(der, &raw); err != nil {
			return false
		}
		if sig = rawKeyOIDs[raw.Alg.OID.String()]; sig.name == "" {
			sig = named{"UNRESOLVED", "signature"}
		}
	}
	res := "resolved"
	if sig.name == "UNRESOLVED" {
		res = "unresolved"
	}
	sum := sha256.Sum256(der)
	o.found = append(o.found, finding{Item{Location: loc, Line: line, Kind: KindCertificate, Name: "X.509 " + sig.name, Resolution: res}, fmt.Sprintf("%x", sum)})
	o.alg(loc, line, sig)
	key, ok := stdKey(c.PublicKey)
	if !ok {
		var spki struct {
			Alg algID
			Key asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
			return false
		}
		key = rawKey(spki.Alg)
	}
	o.alg(loc, line, key)
	return true
}

func (o *oracle) key(loc string, line int, typ string, a named) bool {
	res := "resolved"
	if a.name == "UNRESOLVED" {
		res = "unresolved"
	}
	o.add(loc, line, KindMaterial, typ, "", res)
	o.alg(loc, line, a)
	return true
}

func exact(der []byte, v any) bool {
	rest, err := asn1.Unmarshal(der, v)
	return err == nil && len(rest) == 0
}

func (o *oracle) spki(loc string, line int, der []byte) bool {
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		if a, ok := stdKey(k); ok {
			return o.key(loc, line, "public-key", a)
		}
	}
	var v struct {
		Alg algID
		Key asn1.BitString
	}
	return exact(der, &v) && o.key(loc, line, "public-key", rawKey(v.Alg))
}

func (o *oracle) pkcs8(loc string, line int, der []byte) bool {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if a, ok := stdKey(k); ok {
			return o.key(loc, line, "private-key", a)
		}
	}
	var v struct {
		Version int
		Alg     algID
		Key     []byte
	}
	return exact(der, &v) && v.Version == 0 && o.key(loc, line, "private-key", rawKey(v.Alg))
}

func (o *oracle) sec1(loc string, line int, der []byte) bool {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		a, _ := stdKey(k)
		return o.key(loc, line, "private-key", a)
	}
	var v struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		Pub     asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	return exact(der, &v) && v.Version == 1 && v.Curve.String() == "1.3.132.0.10" &&
		o.key(loc, line, "private-key", named{"ECDSA-secp256k1", "signature"})
}

// scheme reads the algorithms of a PBES2 or PKCS#12 encryption scheme.
func scheme(a algID) []named {
	if a.OID.String() == "1.2.840.113549.1.12.1.3" {
		return []named{{"DES-EDE3-CBC", "block-cipher"}}
	}
	var p struct{ KDF, Cipher algID }
	if a.OID.String() != "1.2.840.113549.1.5.13" || !exact(a.Params.FullBytes, &p) || p.KDF.OID.String() != "1.2.840.113549.1.5.12" {
		return nil
	}
	var kdf struct {
		Salt []byte
		Iter int
		PRF  algID `asn1:"optional"`
	}
	if !exact(p.KDF.Params.FullBytes, &kdf) || kdf.Iter != 2048 {
		return nil
	}
	k := named{"PBKDF2-HMAC-SHA-1", "kdf"}
	if kdf.PRF.OID.String() == "1.2.840.113549.2.9" {
		k.name = "PBKDF2-HMAC-SHA-256"
	}
	c := map[string]string{"2.16.840.1.101.3.4.1.2": "AES-128-CBC", "2.16.840.1.101.3.4.1.42": "AES-256-CBC"}[p.Cipher.OID.String()]
	return []named{{c, "block-cipher"}, k}
}

func (o *oracle) encryptedPKCS8(loc string, line int, der []byte) bool {
	var v struct {
		Alg  algID
		Data []byte
	}
	if !exact(der, &v) {
		return false
	}
	algs := scheme(v.Alg)
	if algs == nil {
		return false
	}
	o.add(loc, line, KindMaterial, "private-key", "", "unresolved")
	for _, a := range algs {
		o.alg(loc, line, a)
	}
	return true
}

func (o *oracle) pkcs12(loc string, der []byte) bool {
	type contentInfo struct {
		OID     asn1.ObjectIdentifier
		Content asn1.RawValue // [0] EXPLICIT; Bytes is what it wraps
	}
	var pfx struct {
		Version int
		Auth    contentInfo
		Mac     struct {
			Digest struct {
				Alg    algID
				Digest []byte
			}
			Salt []byte
			Iter int
		}
	}
	var auth []byte
	var safes []contentInfo
	if !exact(der, &pfx) || pfx.Version != 3 || !exact(pfx.Auth.Content.Bytes, &auth) || !exact(auth, &safes) {
		return false
	}
	o.add(loc, 0, KindMaterial, "other", "", "unresolved")
	mac := map[string]string{"1.3.14.3.2.26": "HMAC-SHA-1", "2.16.840.1.101.3.4.2.1": "HMAC-SHA-256"}[pfx.Mac.Digest.Alg.OID.String()]
	o.alg(loc, 0, named{mac, "mac"})
	for _, s := range safes {
		var a algID
		switch s.OID.String() {
		case "1.2.840.113549.1.7.6":
			var e struct {
				Version int
				Info    struct {
					OID  asn1.ObjectIdentifier
					Alg  algID
					Data asn1.RawValue
				}
			}
			if !exact(s.Content.Bytes, &e) {
				return false
			}
			a = e.Info.Alg
		case "1.2.840.113549.1.7.1":
			var content []byte
			var bags []struct {
				OID asn1.ObjectIdentifier
				Key struct {
					Alg  algID
					Data []byte
				} `asn1:"explicit,tag:0"`
			}
			if !exact(s.Content.Bytes, &content) || !exact(content, &bags) || len(bags) != 1 {
				return false
			}
			a = bags[0].Key.Alg
		}
		for _, n := range scheme(a) {
			o.alg(loc, 0, n)
		}
	}
	return true
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	return b[4 : 4+n], b[4+n:], true
}

func sshFields(b []byte) (out [][]byte) {
	for len(b) > 0 {
		s, rest, ok := sshString(b)
		if !ok {
			return out
		}
		out, b = append(out, s), rest
	}
	return out
}

func (o *oracle) openssh(loc string, line int, b []byte) bool {
	b, ok := bytes.CutPrefix(b, []byte("openssh-key-v1\x00"))
	if !ok {
		return false
	}
	var head [3]string
	for i := range head {
		var s []byte
		if s, b, ok = sshString(b); !ok {
			return false
		}
		head[i] = string(s)
	}
	if len(b) < 4 || binary.BigEndian.Uint32(b) != 1 {
		return false
	}
	parts := sshFields(b[4:])
	if len(parts) != 2 {
		return false
	}
	pub := sshFields(parts[0])
	var a named
	switch string(pub[0]) {
	case "ssh-ed25519":
		a = named{"Ed25519", "signature"}
	case "ssh-rsa":
		a = named{fmt.Sprintf("RSA-%d", (len(pub[2])-1)*8), "pke"}
	case "ecdsa-sha2-nistp256":
		a = named{"ECDSA-P-256", "signature"}
	}
	if head[0] == "none" {
		sec := parts[1]
		return len(sec)%8 == 0 && bytes.Equal(sec[:4], sec[4:8]) && o.key(loc, line, "private-key", a)
	}
	if head[0] != "aes256-ctr" || head[1] != "bcrypt" || len(parts[1])%16 != 0 {
		return false
	}
	o.add(loc, line, KindMaterial, "private-key", "", "unresolved")
	for _, n := range []named{a, {"AES-256-CTR", "block-cipher"}, {"bcrypt", "kdf"}} {
		o.alg(loc, line, n)
	}
	return true
}

var beginRE = regexp.MustCompile(`(?m)^-----BEGIN ([A-Z0-9 ]+)-----\r?$`)

// file reads one file. Text is searched for PEM blocks, everything else is
// tried as DER or key store.
func (o *oracle) file(loc string, data []byte) {
	bad := false
	if marks := beginRE.FindAllSubmatchIndex(data, -1); marks != nil {
		for _, m := range marks {
			line := bytes.Count(data[:m[0]], []byte("\n")) + 1
			label := string(data[m[2]:m[3]])
			parsers := map[string]func(string, int, []byte) bool{
				"CERTIFICATE": o.cert, "PRIVATE KEY": o.pkcs8, "PUBLIC KEY": o.spki, "EC PRIVATE KEY": o.sec1,
				"ENCRYPTED PRIVATE KEY": o.encryptedPKCS8, "OPENSSH PRIVATE KEY": o.openssh,
				"RSA PRIVATE KEY": func(l string, n int, der []byte) bool {
					k, err := x509.ParsePKCS1PrivateKey(der)
					if err != nil {
						return false
					}
					a, _ := stdKey(k)
					return o.key(l, n, "private-key", a)
				},
				"RSA PUBLIC KEY": func(l string, n int, der []byte) bool {
					k, err := x509.ParsePKCS1PublicKey(der)
					if err != nil {
						return false
					}
					a, _ := stdKey(k)
					return o.key(l, n, "public-key", a)
				},
			}
			parse, known := parsers[label]
			if !known {
				continue
			}
			end := []byte("-----END " + label + "-----")
			i := bytes.Index(data[m[0]:], end)
			if i < 0 {
				bad = true
				continue
			}
			b, _ := pem.Decode(data[m[0] : m[0]+i+len(end)])
			if b == nil {
				bad = true
				continue
			}
			if dek := b.Headers["DEK-Info"]; dek != "" {
				name, _, _ := strings.Cut(dek, ",")
				name = map[string]string{"AES-128-CBC": "AES-128-CBC", "DES-EDE3-CBC": "DES-EDE3-CBC"}[name]
				o.add(loc, line, KindMaterial, "private-key", "", "unresolved")
				o.alg(loc, line, named{name, "block-cipher"})
				continue
			}
			bad = !parse(loc, line, b.Bytes) || bad
		}
	} else if len(data) > 4 && (data[0] == 0x30 || data[0] == 0xfe || data[0] == 0xce) {
		magic := binary.BigEndian.Uint32(data)
		switch {
		case magic == 0xfeedfeed || magic == 0xcececece:
			o.add(loc, 0, KindMaterial, "other", "", "unresolved")
		case o.cert(loc, 0, data), o.pkcs8(loc, 0, data), o.sec1(loc, 0, data), o.encryptedPKCS8(loc, 0, data), o.spki(loc, 0, data), o.pkcs12(loc, data):
		default:
			bad = true
		}
	}
	if bad {
		o.skipped = append(o.skipped, loc)
	}
}

func (o *oracle) dir(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		o.file(filepath.ToSlash(rel), data)
		return err
	})
}

func untar(r io.Reader) (names []string, files map[string][]byte, err error) {
	files = map[string][]byte{}
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return names, files, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(t)
		if err != nil {
			return nil, nil, err
		}
		names, files[h.Name] = append(names, h.Name), data
	}
}

func sumOf(b []byte) string { s := sha256.Sum256(b); return fmt.Sprintf("sha256:%x", s) }

// archive returns the verified, uncompressed layers of an image.
func archive(p string) (layers [][]byte, err error) {
	files := map[string][]byte{}
	if st, err := os.Stat(p); err != nil {
		return nil, err
	} else if st.IsDir() {
		if err := fs.WalkDir(os.DirFS(p), ".", func(n string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			files[n], err = os.ReadFile(filepath.Join(p, n))
			return err
		}); err != nil {
			return nil, err
		}
	} else {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if _, files, err = untar(bytes.NewReader(raw)); err != nil {
			return nil, err
		}
	}
	var blobs [][]byte
	var config []byte
	if raw, ok := files["manifest.json"]; ok {
		var m []struct {
			Config string
			Layers []string
		}
		if err := json.Unmarshal(raw, &m); err != nil || len(m) != 1 {
			return nil, errors.New("bad docker manifest")
		}
		config = files[m[0].Config]
		for _, l := range m[0].Layers {
			blobs = append(blobs, files[l])
		}
	} else {
		get := func(d string) ([]byte, error) {
			b, ok := files["blobs/sha256/"+strings.TrimPrefix(d, "sha256:")]
			if !ok || sumOf(b) != d {
				return nil, errors.New("blob does not match its digest")
			}
			return b, nil
		}
		type desc struct{ Digest string }
		var idx struct{ Manifests []desc }
		if err := json.Unmarshal(files["index.json"], &idx); err != nil || len(idx.Manifests) != 1 {
			return nil, errors.New("bad OCI index")
		}
		raw, err := get(idx.Manifests[0].Digest)
		if err != nil {
			return nil, err
		}
		var m struct {
			Config desc
			Layers []desc
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		if config, err = get(m.Config.Digest); err != nil {
			return nil, err
		}
		for _, l := range m.Layers {
			b, err := get(l.Digest)
			if err != nil {
				return nil, err
			}
			blobs = append(blobs, b)
		}
	}
	var cfg struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(config, &cfg); err != nil || len(cfg.RootFS.DiffIDs) != len(blobs) {
		return nil, errors.New("bad image configuration")
	}
	for i, b := range blobs {
		if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
			z, err := gzip.NewReader(bytes.NewReader(b))
			if err != nil {
				return nil, err
			}
			if b, err = io.ReadAll(z); err != nil {
				return nil, err
			}
		}
		if sumOf(b) != cfg.RootFS.DiffIDs[i] {
			return nil, errors.New("layer does not match its diff id")
		}
		layers = append(layers, b)
	}
	return layers, nil
}

var cryptoPackages = []string{"libssl3", "libcrypto3", "libgnutls30", "libgcrypt20"}

func (o *oracle) packages(db []byte, name, version string) {
	for rec := range strings.SplitSeq(string(db), "\n\n") {
		f := map[string]string{}
		for l := range strings.SplitSeq(rec, "\n") {
			k, v, _ := strings.Cut(l, ":")
			f[k] = strings.TrimSpace(v)
		}
		if st, ok := f["Status"]; slices.Contains(cryptoPackages, f[name]) && (!ok || strings.HasSuffix(st, " installed")) {
			o.found = append(o.found, finding{item: Item{Kind: KindLibrary, Name: f[name], Primitive: f[version]}})
		}
	}
}

func (o *oracle) image(p string) error {
	layers, err := archive(p)
	if err != nil {
		return err
	}
	live, deleted := map[string][]byte{}, map[string][]byte{}
	for _, l := range layers {
		names, files, err := untar(bytes.NewReader(l))
		if err != nil {
			return err
		}
		for _, n := range names { // whiteouts concern lower layers only
			dir, base := path.Split(n)
			w, ok := strings.CutPrefix(base, ".wh.")
			if !ok {
				continue
			}
			target := dir + w
			for _, q := range slices.Collect(maps.Keys(live)) {
				if q == target || strings.HasPrefix(q, target+"/") || w == ".wh..opq" && strings.HasPrefix(q, dir) {
					deleted[q] = live[q]
					delete(live, q)
				}
			}
		}
		for _, n := range names {
			if fs.ValidPath(n) && !strings.HasPrefix(path.Base(n), ".wh.") {
				live[n] = files[n]
			}
		}
	}
	for n, data := range live {
		o.file("app!/"+n, data)
	}
	o.packages(live["var/lib/dpkg/status"], "Package", "Version")
	o.packages(live["lib/apk/db/installed"], "P", "V")
	gone := &oracle{}
	for n, data := range deleted {
		one := &oracle{}
		one.file("app!/"+n, data)
		if slices.ContainsFunc(one.found, func(f finding) bool { return f.item.Name == "private-key" }) {
			gone.found = append(gone.found, one.found...)
		}
	}
	for _, f := range gone.found {
		f.item.Deleted = f.item.Kind == KindMaterial
		o.found = append(o.found, f)
	}
	return nil
}

func (o *oracle) tls(ctx context.Context, t Target) {
	loc := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	ok := false
	certs := map[string]bool{}
	handshake := func(version uint16, suites []uint16) uint16 {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{
			MinVersion: version, MaxVersion: version, CipherSuites: suites, ServerName: t.ServerName,
			InsecureSkipVerify: true, //nolint:gosec // the test looks at certificates, it does not trust them
		}}
		c, err := d.DialContext(ctx, "tcp4", loc)
		if err != nil {
			return 0
		}
		defer func() { _ = c.Close() }()
		st := c.(*tls.Conn).ConnectionState()
		for name, id := range tlsGroups {
			if id != st.CurveID {
				continue
			}
			prim := "key-agree"
			switch {
			case strings.Contains(name, "MLKEM"):
				prim = "combiner"
			case strings.HasPrefix(name, "P-"):
				name = "ECDH-" + name
			}
			o.alg(loc, 0, named{name, prim})
		}
		for _, crt := range st.PeerCertificates {
			if s := sumOf(crt.Raw); !certs[s] {
				certs[s] = true
				o.cert(loc, 0, crt.Raw)
			}
		}
		return st.CipherSuite
	}
	for name, v := range tlsVersions {
		var suites []string
		if v == tls.VersionTLS13 {
			if s := handshake(v, nil); s != 0 {
				suites = append(suites, tls.CipherSuiteName(s))
			}
		} else {
			for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
				if slices.Contains(s.SupportedVersions, v) && handshake(v, []uint16{s.ID}) != 0 {
					suites = append(suites, s.Name)
				}
			}
		}
		if len(suites) == 0 {
			continue
		}
		ok = true
		o.add(loc, 0, KindProtocol, "tls "+name, strings.Join(suites, ","), "resolved")
	}
	if !ok {
		o.skipped = append(o.skipped, loc)
	}
}

// oracleScan is a ScanFunc. It turns the findings into a real CBOM, so the way
// from a BOM to items is covered, too.
func oracleScan(ctx context.Context, in Input) (*cbom.BOM, error) {
	o := &oracle{}
	var err error
	switch in.Source {
	case SourceKeyfile:
		err = o.dir(in.Root)
	case SourceImage:
		err = o.image(in.Archive)
	case SourceTLS:
		for _, t := range in.Targets {
			o.tls(ctx, t)
		}
	}
	if err != nil {
		return nil, err
	}
	return o.bom(in.Source)
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func (o *oracle) bom(source string) (*cbom.BOM, error) {
	one := 1
	b := &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Version: &one}
	slices.Sort(o.skipped)
	props := []cbom.Property{{Name: "pqtrail:" + source + ".skipped.unreadable", Value: strconv.Itoa(len(o.skipped))}}
	for _, s := range o.skipped {
		props = append(props, cbom.Property{Name: "pqtrail:" + source + ".skipped.path", Value: s})
	}
	b.Metadata = &cbom.Metadata{Extra: cbom.Extra{"properties": raw(props)}}
	for i, f := range o.found {
		it := f.item
		if it.Kind == KindLibrary {
			b.Components = append(b.Components, cbom.Component{Type: "library", BOMRef: fmt.Sprintf("lib:%s", it.Name), Name: it.Name, Version: it.Primitive})
			continue
		}
		c := cbom.Component{Type: cbom.TypeCryptoAsset, BOMRef: fmt.Sprintf("crypto:%d", i), Name: it.Name, CryptoProperties: &cbom.CryptoProperties{}}
		occ := cbom.Occurrence{Location: it.Location}
		if it.Line > 0 {
			occ.Line = &it.Line
		}
		if it.Deleted {
			occ.AdditionalContext = PropDeleted + "=true"
		}
		c.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{occ}}
		c.SetProp(cbom.PropResolution, it.Resolution)
		c.SetProp(cbom.PropSource, source)
		cp := c.CryptoProperties
		switch it.Kind {
		case KindAlgorithm:
			cp.AssetType = "algorithm"
			cp.AlgorithmProperties = &cbom.AlgorithmProperties{Primitive: it.Primitive}
		case KindCertificate:
			cp.AssetType = "certificate"
			cp.Extra = cbom.Extra{"certificateProperties": raw(map[string]any{"fingerprint": map[string]string{"alg": "SHA-256", "content": f.sum}})}
		case KindMaterial:
			cp.AssetType = "related-crypto-material"
			cp.RelatedCryptoMaterialProperties = &cbom.RelatedCryptoMaterialProperties{Type: it.Name}
			c.Name = "any name: not measured"
		case KindProtocol:
			cp.AssetType = "protocol"
			var suites []map[string]string
			for s := range strings.SplitSeq(it.Primitive, ",") {
				suites = append(suites, map[string]string{"name": s})
			}
			_, v, _ := strings.Cut(it.Name, " ")
			cp.Extra = cbom.Extra{"protocolProperties": raw(map[string]any{"type": "tls", "version": v, "cipherSuites": suites})}
		}
		b.Components = append(b.Components, c)
	}
	return b, cbom.Normalize(b)
}

const corpusRoot = "../../corpus"

// TestFixturesMatchRecipes is the central check of the corpora.
func TestFixturesMatchRecipes(t *testing.T) {
	for _, source := range []string{SourceKeyfile, SourceTLS, SourceImage} {
		t.Run(source, func(t *testing.T) {
			recipes, err := Load(corpusRoot, source)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Measure(t.Context(), recipes, oracleScan)
			if err != nil {
				t.Fatal(err)
			}
			for _, ex := range rep.Examples {
				if ex.FP+ex.FN+len(ex.Violations) > 0 || ex.Skipped != ex.MustSkip {
					t.Errorf("%s: FP %q\nFN %q\nviolations %q, skip list %d/%d", ex.ID, ex.FalsePositives, ex.FalseNegatives, ex.Violations, ex.Skipped, ex.MustSkip)
				}
			}
		})
	}
}
