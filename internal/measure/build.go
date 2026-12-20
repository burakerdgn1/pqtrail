package measure

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Target is a TLS server the example started on 127.0.0.1.
type Target struct {
	Host       string
	Port       int
	ServerName string
}

// Input is what a scanner gets for one example.
type Input struct {
	Source  string
	Root    string   // keyfile: directory to scan
	Archive string   // image: archive file or OCI layout directory
	Targets []Target // tls: the permitted targets
}

// Fixture is a generated example.
type Fixture struct {
	Input    Input
	Expected []Item

	recipe   *Recipe
	unscored []Item
	content  map[string]built  // generated files by path; in images also by "path@layer"
	places   map[string]string // recipe place -> location in the corpus form
	secrets  [][]byte
	addrs    map[string]string // tls: "server:<name>" -> host:port
	closers  []func()
}

// built is a generated file with the line on which each part starts.
type built struct {
	data  []byte
	lines []int // 1-based first line per part; nil for files without lines
	parts []PartSpec
}

// Close stops the servers of the example.
func (f *Fixture) Close() {
	for _, c := range f.closers {
		c()
	}
	f.closers = nil
}

// Build generates r below dir, which must be an empty directory.
func Build(ctx context.Context, r *Recipe, dir string) (*Fixture, error) {
	f := &Fixture{
		Input: Input{Source: r.Source}, recipe: r, content: map[string]built{},
		places: map[string]string{}, addrs: map[string]string{}, secrets: [][]byte{[]byte(password)},
	}
	b, err := newBuilder(r)
	if err == nil {
		f.secrets = append(f.secrets, b.secrets...)
		switch r.Source {
		case SourceKeyfile:
			err = b.keyfiles(f, dir)
		case SourceImage:
			err = b.image(f, dir)
		case SourceTLS:
			err = b.servers(ctx, f)
		default:
			err = errors.New("unknown source")
		}
	}
	if err == nil {
		err = f.resolve()
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("measure: example %s: %w", r.ID, err)
	}
	return f, nil
}

type builder struct {
	recipe  *Recipe
	keys    map[string]*key
	certs   map[string][]byte
	secrets [][]byte
}

func newBuilder(r *Recipe) (*builder, error) {
	b := &builder{recipe: r, keys: map[string]*key{}, certs: map[string][]byte{}}
	for n, alg := range r.Keys {
		k, err := newKey(alg, n)
		if err != nil {
			return nil, err
		}
		b.keys[n] = k
		b.secrets = append(b.secrets, k.secrets...)
	}
	for n, c := range r.Certs {
		subject, issuer := b.keys[c.Key], c
		if c.Issuer != "" {
			i, ok := r.Certs[c.Issuer]
			if !ok {
				return nil, fmt.Errorf("certificate %q: unknown issuer", n)
			}
			issuer = i
		}
		if subject == nil || b.keys[issuer.Key] == nil {
			return nil, fmt.Errorf("certificate %q: unknown key", n)
		}
		der, err := newCert(c, issuer.Subject, subject, b.keys[issuer.Key])
		if err != nil {
			return nil, fmt.Errorf("certificate %q: %w", n, err)
		}
		b.certs[n] = der
	}
	return b, nil
}

// safePath reports whether p stays below the directory it is written to.
func safePath(p string) bool { return filepath.IsLocal(filepath.FromSlash(p)) }

func (b *builder) keyfiles(f *Fixture, dir string) error {
	f.Input.Root = dir
	for _, s := range b.recipe.Files {
		if !safePath(s.Path) || s.Dir || s.Hardlink != "" {
			return fmt.Errorf("file %q: not allowed in a directory example", s.Path)
		}
		p := filepath.Join(dir, filepath.FromSlash(s.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if s.Symlink != "" {
			if err := os.Symlink(filepath.FromSlash(s.Symlink), p); err != nil {
				return err
			}
			continue
		}
		c, err := b.file(s)
		if err != nil {
			return fmt.Errorf("file %q: %w", s.Path, err)
		}
		if err := os.WriteFile(p, c.data, 0o600); err != nil {
			return err
		}
		f.content[s.Path], f.places[s.Path] = c, s.Path
	}
	return nil
}

// file renders the parts of s.
func (b *builder) file(s FileSpec) (built, error) {
	out := built{parts: s.Parts}
	binary := false
	var text bytes.Buffer
	for _, p := range s.Parts {
		raw, bin, err := b.part(p)
		if err != nil {
			return built{}, err
		}
		if bin && len(s.Parts) != 1 {
			return built{}, errors.New("a binary part must be the only part")
		}
		binary = binary || bin
		out.lines = append(out.lines, bytes.Count(text.Bytes(), []byte{'\n'})+1)
		text.Write(raw)
	}
	out.data = text.Bytes()
	if binary {
		out.lines = nil
		return out, nil
	}
	if s.CRLF {
		out.data = bytes.ReplaceAll(out.data, []byte("\n"), []byte("\r\n"))
	}
	return out, nil
}

func (b *builder) part(p PartSpec) (data []byte, binary bool, err error) {
	var label string
	var headers map[string]string
	switch {
	case p.Text != "":
		return []byte(p.Text), false, nil
	case p.Cert != "":
		label = "CERTIFICATE"
		if data = b.certs[p.Cert]; data == nil {
			return nil, false, fmt.Errorf("unknown certificate %q", p.Cert)
		}
	case p.Key != "":
		if data, label, headers, err = b.key(p); err != nil {
			return nil, false, err
		}
	case p.Store != nil:
		data, err = b.store(*p.Store)
		return cut(data, p.Cut), true, err
	case p.Random > 0:
		data = random(p.Random)
		if p.Base64 {
			return []byte(wrap64(data)), false, nil
		}
		if label = p.Label; label == "" {
			return data, true, nil
		}
	default:
		return nil, false, errors.New("empty part")
	}
	if p.DER {
		return cut(data, p.Cut), true, nil
	}
	enc := pem.EncodeToMemory(&pem.Block{Type: label, Headers: headers, Bytes: data})
	switch p.Cut {
	case "body": // valid armour, damaged content: the DER ends too early
		enc = pem.EncodeToMemory(&pem.Block{Type: label, Headers: headers, Bytes: data[:len(data)/3]})
	case "end":
		enc = enc[:bytes.Index(enc, []byte("-----END"))]
	case "half":
		enc = append(enc[:bytes.LastIndexByte(enc[:len(enc)/2], '\n')], '\n')
	}
	return enc, false, nil
}

func cut(data []byte, how string) []byte {
	if how == "half" {
		return data[:len(data)/2]
	}
	return data
}

func wrap64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 76 {
		out.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	return out.String() + s + "\n"
}

func (b *builder) key(p PartSpec) (data []byte, label string, headers map[string]string, err error) {
	k := b.keys[p.Key]
	if k == nil {
		return nil, "", nil, fmt.Errorf("unknown key %q", p.Key)
	}
	switch p.Format {
	case "pkcs8":
		if p.Enc == "" {
			return k.pkcs8, "PRIVATE KEY", nil, nil
		}
		enc, ok := encryptions[p.Enc]
		if !ok {
			return nil, "", nil, fmt.Errorf("unknown encryption %q", p.Enc)
		}
		alg, ct, err := enc(k.pkcs8)
		return seq(alg, octets(ct)), "ENCRYPTED PRIVATE KEY", nil, err
	case "pkcs1", "sec1":
		data, label = k.sec1, "EC PRIVATE KEY"
		if p.Format == "pkcs1" {
			var info struct {
				Version int
				Alg     asn1.RawValue
				Key     []byte
			}
			if _, err := asn1.Unmarshal(k.pkcs8, &info); err != nil {
				return nil, "", nil, err
			}
			data, label = info.Key, "RSA PRIVATE KEY"
		}
		if data == nil || p.Format == "pkcs1" && !strings.HasPrefix(k.alg, "rsa-") {
			return nil, "", nil, fmt.Errorf("%s key has no %s encoding", k.alg, p.Format)
		}
		if p.Enc == "" {
			return data, label, nil, nil
		}
		c, ok := map[string]x509.PEMCipher{"dek-aes-128-cbc": x509.PEMCipherAES128, "dek-des-ede3-cbc": x509.PEMCipher3DES}[p.Enc]
		if !ok {
			return nil, "", nil, fmt.Errorf("unknown encryption %q", p.Enc)
		}
		//nolint:staticcheck // the insecure legacy format is what the example is about
		blk, err := x509.EncryptPEMBlock(randReader{}, label, data, []byte(password), c)
		if err != nil {
			return nil, "", nil, err
		}
		return blk.Bytes, label, blk.Headers, nil
	case "openssh":
		if p.Enc != "" && p.Enc != "aes256-ctr" {
			return nil, "", nil, fmt.Errorf("unknown encryption %q", p.Enc)
		}
		data, err = newOpenSSH(k, p.Enc != "")
		return data, "OPENSSH PRIVATE KEY", nil, err
	case "spki":
		return k.spki, "PUBLIC KEY", nil, nil
	case "pkcs1-public":
		var info struct {
			Alg asn1.RawValue
			Key asn1.BitString
		}
		if _, err := asn1.Unmarshal(k.spki, &info); err != nil {
			return nil, "", nil, err
		}
		return info.Key.Bytes, "RSA PUBLIC KEY", nil, nil
	}
	return nil, "", nil, fmt.Errorf("unknown key format %q", p.Format)
}

type randReader struct{}

func (randReader) Read(p []byte) (int, error) { return copy(p, random(len(p))), nil }

func (b *builder) store(s StoreSpec) ([]byte, error) {
	var p8 []byte
	if s.Key != "" {
		k := b.keys[s.Key]
		if k == nil {
			return nil, fmt.Errorf("unknown key %q", s.Key)
		}
		p8 = k.pkcs8
	}
	var certs [][]byte
	for _, n := range s.Certs {
		c := b.certs[n]
		if c == nil {
			return nil, fmt.Errorf("unknown certificate %q", n)
		}
		certs = append(certs, c)
	}
	switch s.Type {
	case "pkcs12", "pkcs12-3des":
		return newPKCS12(s.Type == "pkcs12-3des", p8, certs)
	case "jks", "jceks":
		return newJKS(s.Type == "jceks", p8, certs)
	}
	return nil, fmt.Errorf("unknown store type %q", s.Type)
}

// resolve turns the expectations of the recipe into items with real locations
// and lines.
func (f *Fixture) resolve() error {
	for _, s := range f.recipe.Expect {
		e, err := parseExpect(s)
		if err != nil {
			return err
		}
		it := e.item
		if it.Kind != KindLibrary {
			if it.Location, it.Line, err = f.place(e); err != nil {
				return fmt.Errorf("expectation %q: %w", s, err)
			}
		}
		f.Expected = append(f.Expected, it)
	}
	for _, s := range f.recipe.Unscored {
		e, err := parseExpect(s)
		if err != nil {
			return err
		}
		if _, ok := f.places[e.at]; !ok {
			return fmt.Errorf("unscored pattern %q: no such place", s)
		}
		e.item.Location = f.places[e.at]
		f.unscored = append(f.unscored, e.item)
	}
	for _, s := range f.recipe.MustSkip {
		if _, ok := f.places[s]; !ok {
			return fmt.Errorf("mustSkip %q: no such place", s)
		}
	}
	return nil
}

func (f *Fixture) place(e expectation) (string, int, error) {
	loc, ok := f.places[e.at]
	if !ok {
		return "", 0, errors.New("no such place")
	}
	lines := f.content[e.at].lines
	if e.part == 0 {
		if lines != nil {
			return "", 0, errors.New("a text file needs a part number")
		}
		return loc, 0, nil
	}
	if e.part > len(lines) {
		return "", 0, errors.New("no such part")
	}
	return loc, lines[e.part-1], nil
}

// locate maps a location reported by a scanner to the form of the corpus:
// binary files have no lines, an image is known by the path after "!/", and a
// TLS server by its name in the recipe.
func (f *Fixture) locate(location string, line int) (string, int) {
	switch f.Input.Source {
	case SourceImage:
		_, p, ok := strings.Cut(location, "!/")
		if !ok {
			return location, line
		}
		location = "!/" + p
		if c, ok := f.content[p]; ok && c.lines == nil {
			line = 0
		}
	case SourceTLS:
		for name, addr := range f.addrs {
			if addr == location {
				return name, 0
			}
		}
	default:
		if c, ok := f.content[location]; ok && c.lines == nil {
			line = 0
		}
	}
	return location, line
}
