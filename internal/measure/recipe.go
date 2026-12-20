package measure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Sources with a corpus, named as in pqtrail:source.
const (
	SourceKeyfile = "keyfile"
	SourceTLS     = "tls"
	SourceImage   = "image"
)

// Splits of a corpus. Scanner authors must not read held-out recipes.
const (
	SplitDev     = "dev"
	SplitHeldOut = "heldout"
)

// sourceDirs maps a source to its folder below corpus/.
var sourceDirs = map[string]string{SourceKeyfile: "keyfiles", SourceTLS: "tls", SourceImage: "image"}

// Recipe describes one example: what to generate and what a scanner has to
// report about it.
type Recipe struct {
	ID          string              `json:"id"`
	Source      string              `json:"source"`
	Split       string              `json:"split"`
	Category    string              `json:"category"`
	Description string              `json:"description"`
	Keys        map[string]string   `json:"keys,omitempty"` // name -> algorithm, e.g. "rsa-2048"
	Certs       map[string]CertSpec `json:"certs,omitempty"`
	Files       []FileSpec          `json:"files,omitempty"`   // keyfile
	Image       *ImageSpec          `json:"image,omitempty"`   // image
	Servers     []ServerSpec        `json:"servers,omitempty"` // tls

	// Expect lists "at|kind|name|primitive|resolution[|deleted]"; at is
	// "path#part" (text files), "path" (binary files), "server:<name>" or ""
	// (libraries). "*" as name or primitive matches anything.
	Expect []string `json:"expect"`
	// Unscored lists patterns in the same form (without part) for findings the
	// contract leaves open. Such findings are counted separately, not as FP.
	Unscored []string `json:"unscored,omitempty"`
	// MustSkip lists files or servers that cannot be read and must therefore
	// be named in pqtrail:<source>.skipped.*; reported apart from precision.
	MustSkip []string `json:"mustSkip,omitempty"`
	// AllowError accepts a scanner error as "nothing found" (hostile input).
	AllowError bool `json:"allowError,omitempty"`
}

// CertSpec describes a certificate. Without Issuer it is self-signed.
type CertSpec struct {
	Subject   string   `json:"subject"`
	Key       string   `json:"key"`
	Issuer    string   `json:"issuer,omitempty"` // name of another certificate
	Sig       string   `json:"sig"`
	NotBefore string   `json:"notBefore,omitempty"` // YYYY-MM-DD, default 2026-01-01
	NotAfter  string   `json:"notAfter,omitempty"`  // YYYY-MM-DD, default 2036-01-01
	CA        bool     `json:"ca,omitempty"`
	DNS       []string `json:"dns,omitempty"`
}

// FileSpec describes one directory entry or tar entry.
type FileSpec struct {
	Path     string     `json:"path"`
	Parts    []PartSpec `json:"parts,omitempty"`
	CRLF     bool       `json:"crlf,omitempty"`
	Symlink  string     `json:"symlink,omitempty"`
	Hardlink string     `json:"hardlink,omitempty"` // images only
	Dir      bool       `json:"dir,omitempty"`      // images only
}

// PartSpec is one piece of a file; exactly one of its content members is set.
type PartSpec struct {
	Text   string     `json:"text,omitempty"`
	Cert   string     `json:"cert,omitempty"`
	Key    string     `json:"key,omitempty"`
	Store  *StoreSpec `json:"store,omitempty"`
	Random int        `json:"random,omitempty"` // number of random bytes

	Format string `json:"format,omitempty"` // key: pkcs8, pkcs1, sec1, openssh, spki, pkcs1-public
	Enc    string `json:"enc,omitempty"`    // key: encryption of the private key
	DER    bool   `json:"der,omitempty"`    // raw DER instead of PEM
	Label  string `json:"label,omitempty"`  // random: wrap in a PEM block with this label
	Base64 bool   `json:"base64,omitempty"` // random: base64 lines without PEM armour
	Cut    string `json:"cut,omitempty"`    // "end": no END line; "half": first half only; "body": body damaged
}

// StoreSpec describes a key store.
type StoreSpec struct {
	Type  string   `json:"type"` // pkcs12, pkcs12-3des, jks, jceks
	Key   string   `json:"key,omitempty"`
	Certs []string `json:"certs,omitempty"`
}

// ImageSpec describes a container image archive.
type ImageSpec struct {
	Name   string      `json:"name"`   // archive file or directory name
	Format string      `json:"format"` // docker, oci-tar, oci-dir
	Layers []LayerSpec `json:"layers"`
	Tamper string      `json:"tamper,omitempty"` // digest, truncate
}

// LayerSpec is one layer, lowest first.
type LayerSpec struct {
	Gzip    bool       `json:"gzip,omitempty"`
	Entries []FileSpec `json:"entries"`
}

// ServerSpec describes one TLS server on 127.0.0.1.
type ServerSpec struct {
	Name       string   `json:"name"`
	Mode       string   `json:"mode,omitempty"` // "" (TLS), http, close, alert, down
	Min        string   `json:"min,omitempty"`
	Max        string   `json:"max,omitempty"`
	Suites     []string `json:"suites,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Chain      []string `json:"chain,omitempty"` // certificates, leaf first
	ClientAuth string   `json:"clientAuth,omitempty"`
	ServerName string   `json:"serverName,omitempty"` // SNI in the target
	RequireSNI bool     `json:"requireSNI,omitempty"`
}

var idRE = regexp.MustCompile(`^\d{3}-[a-z0-9-]+$`)

// ParseRecipe decodes one recipe strictly and checks its structure.
func ParseRecipe(raw []byte) (*Recipe, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r Recipe
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return &r, r.check()
}

func (r *Recipe) check() error {
	if !idRE.MatchString(r.ID) {
		return fmt.Errorf("bad id %q", r.ID)
	}
	if r.Split != SplitDev && r.Split != SplitHeldOut {
		return fmt.Errorf("bad split %q", r.Split)
	}
	if r.Category == "" || r.Description == "" {
		return errors.New("category and description are required")
	}
	if r.Expect == nil {
		return errors.New("expect is required (may be empty)")
	}
	ok := false
	switch r.Source {
	case SourceKeyfile:
		ok = len(r.Files) > 0 && r.Image == nil && r.Servers == nil
	case SourceImage:
		ok = r.Files == nil && r.Image != nil && r.Servers == nil
	case SourceTLS:
		ok = r.Files == nil && r.Image == nil && len(r.Servers) > 0
	}
	if !ok {
		return fmt.Errorf("content does not fit source %q", r.Source)
	}
	for _, e := range r.Expect {
		if _, err := parseExpect(e); err != nil {
			return err
		}
	}
	for _, u := range r.Unscored {
		p, err := parseExpect(u)
		if err != nil {
			return err
		}
		if p.part != 0 {
			return fmt.Errorf("unscored pattern %q must not name a part", u)
		}
	}
	return nil
}

// expectation is a parsed Expect or Unscored entry.
type expectation struct {
	at   string
	part int // 1-based; 0 if none
	item Item
}

var kinds = []string{KindAlgorithm, KindCertificate, KindMaterial, KindProtocol, KindSuite, KindLibrary}

func parseExpect(s string) (expectation, error) {
	f := strings.Split(s, "|")
	if len(f) != 5 && (len(f) != 6 || f[5] != "deleted") {
		return expectation{}, fmt.Errorf("expectation %q: want at|kind|name|primitive|resolution[|deleted]", s)
	}
	e := expectation{at: f[0], item: Item{Kind: f[1], Name: f[2], Primitive: f[3], Resolution: f[4], Deleted: len(f) == 6}}
	if !slices.Contains(kinds, e.item.Kind) || e.item.Name == "" {
		return e, fmt.Errorf("expectation %q: bad kind or name", s)
	}
	if at, part, ok := strings.Cut(e.at, "#"); ok {
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 {
			return e, fmt.Errorf("expectation %q: bad part", s)
		}
		e.at, e.part = at, n
	}
	return e, nil
}

// Load reads the recipes of one source below corpusRoot, sorted by id. The
// folder (dev/ or heldout/) and the split field must agree.
func Load(corpusRoot, source string) ([]*Recipe, error) {
	dir, ok := sourceDirs[source]
	if !ok {
		return nil, fmt.Errorf("measure: unknown source %q", source)
	}
	var out []*Recipe
	seen := map[string]bool{}
	for _, split := range []string{SplitDev, SplitHeldOut} {
		files, err := filepath.Glob(filepath.Join(corpusRoot, dir, split, "*.json"))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			raw, err := os.ReadFile(f) // #nosec G304 -- corpus path given by the caller
			if err != nil {
				return nil, err
			}
			r, err := ParseRecipe(raw)
			if err != nil {
				return nil, fmt.Errorf("measure: %s: %w", f, err)
			}
			if r.ID+".json" != path.Base(filepath.ToSlash(f)) || r.Split != split || r.Source != source || seen[r.ID] {
				return nil, fmt.Errorf("measure: %s: id, split or source does not match its place", f)
			}
			seen[r.ID] = true
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("measure: no recipes for %s below %s", source, corpusRoot)
	}
	slices.SortFunc(out, func(a, b *Recipe) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
