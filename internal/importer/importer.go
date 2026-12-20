// Package importer reads CBOMs written by other tools, such as CBOMkit, into
// pqtrail's CBOM form.
//
// An imported document is untrusted: its bom-refs are replaced, properties in
// pqtrail's namespace are renamed, and everything that is dropped or changed is
// listed in the Report.
package importer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pqtrail/internal/cbom"
	"pqtrail/internal/jcs"
)

// Limits of Parse. A document beyond one of them is refused as a whole.
const (
	MaxBytes      = 32 << 20
	MaxDepth      = 64        // nested JSON arrays and objects
	MaxValues     = 3_000_000 // JSON values in the document
	MaxComponents = 100_000   // components, nested ones included
	MaxString     = 1 << 20   // bytes of one string
)

// ErrLimit is wrapped by the errors for documents beyond a limit.
var ErrLimit = errors.New("importer: document exceeds a limit")

// SourceImport is the value of pqtrail:source on imported assets.
const SourceImport = "import"

// Properties written by this package. On assets: the values that the canonical
// form does not hold, and the original name. In metadata.properties: what was
// imported and what the import changed.
const (
	propPrefix       = "pqtrail:import."
	propName         = propPrefix + "name"         // asset: name in the imported document
	propUnrecognized = propPrefix + "unrecognized" // asset: why the name was not mapped
	propFile         = propPrefix + "file"
	propSHA256       = propPrefix + "sha256"
	propSpecVersion  = propPrefix + "specVersion"

	foreignPrefix = "foreign:"
	maxSample     = 50
	unnamed       = "(unnamed)"
)

// Note is one dropped or changed member.
type Note struct {
	Pointer string // JSON pointer into the imported document
	Detail  string // what happened; never contains key material
}

// Renamed is an algorithm whose name was made canonical.
type Renamed struct {
	Pointer, Old, New string
}

// Unrecognized is an algorithm that was left as it is, because the canonical
// name is not certain.
type Unrecognized struct {
	Pointer, Name, Reason string
}

// Tool is a tool that the imported document names as its source.
type Tool struct {
	Name, Version, Publisher string
}

// Report lists what Parse did. Notes are in document order.
type Report struct {
	Source       string // base name given by the caller
	SHA256       string // of the imported bytes
	SpecVersion  string // of the imported document
	Tools        []Tool
	Components   int // components read, nested ones included
	CryptoAssets int // of these, cryptographic assets
	Merged       int // components that were the same as another one and were merged into it
	Renamed      []Renamed
	Unrecognized []Unrecognized
	Dropped      []Note
	Changed      []Note
}

func (r *Report) drop(pointer, detail string) {
	r.Dropped = append(r.Dropped, Note{pointer, detail})
}

func (r *Report) change(pointer, detail string) {
	r.Changed = append(r.Changed, Note{pointer, detail})
}

// Parse reads a CycloneDX 1.6 or 1.7 JSON document and returns it as a
// normalized CycloneDX 1.7 CBOM. sourceName names the document in the result;
// only its last path element is used. The result depends on nothing but raw
// and that name.
//
// Parse fails for documents that are beyond a limit, not strict JSON (duplicate
// members, invalid UTF-8, trailing data) or not valid against the CycloneDX 1.7
// schema. 1.6 documents are checked against the 1.7 schema too.
func Parse(raw []byte, sourceName string) (*cbom.BOM, *Report, error) {
	if err := checkSize(raw); err != nil {
		return nil, nil, err
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("importer: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, nil, fmt.Errorf("importer: %w", err)
	}
	doc, ok := tree.(map[string]any)
	if !ok || doc["bomFormat"] != "CycloneDX" {
		return nil, nil, errors.New("importer: not a CycloneDX JSON document")
	}
	version, _ := doc["specVersion"].(string)
	if version != "1.6" && version != cbom.SpecVersion {
		return nil, nil, fmt.Errorf("importer: CycloneDX version %.20q is not supported, want 1.6 or 1.7", version)
	}
	sum := sha256.Sum256(raw)
	rep := &Report{Source: baseName(sourceName), SHA256: hex.EncodeToString(sum[:]), SpecVersion: version}
	if version != cbom.SpecVersion {
		rep.change("/specVersion", version+" upgraded to "+cbom.SpecVersion)
		doc["specVersion"] = cbom.SpecVersion
	}
	if _, ok := doc["$schema"]; ok {
		rep.drop("/$schema", "names the schema of the imported document")
		delete(doc, "$schema")
	}
	if canon, err = json.Marshal(doc); err != nil {
		return nil, nil, fmt.Errorf("importer: %w", err)
	}
	if err := cbom.Validate(canon); err != nil {
		return nil, nil, fmt.Errorf("importer: %s: %w", strconv.Quote(rep.Source), err)
	}
	cleanStrings(rep, doc, "")
	if canon, err = json.Marshal(doc); err != nil {
		return nil, nil, fmt.Errorf("importer: %w", err)
	}
	in, err := cbom.Parse(canon)
	if err != nil {
		return nil, nil, fmt.Errorf("importer: %w", err)
	}
	b, err := convert(in, rep)
	if err != nil {
		return nil, nil, err
	}
	return b, rep, nil
}

// checkSize bounds the memory that parsing can take. It only counts; whether
// the document is JSON is decided later.
func checkSize(raw []byte) error {
	if len(raw) > MaxBytes {
		return fmt.Errorf("%w: more than %d bytes", ErrLimit, MaxBytes)
	}
	depth, values, start := 0, 0, -1
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if start >= 0 {
			switch c {
			case '\\':
				i++
			case '"':
				if i-start > MaxString {
					return fmt.Errorf("%w: string longer than %d bytes", ErrLimit, MaxString)
				}
				start = -1
			}
			continue
		}
		switch c {
		case '"':
			start = i
		case '[', '{':
			depth++
			values++
		case ']', '}':
			depth--
		case ',':
			values++
		}
		if depth > MaxDepth {
			return fmt.Errorf("%w: nested deeper than %d", ErrLimit, MaxDepth)
		}
		if values > MaxValues {
			return fmt.Errorf("%w: more than %d values", ErrLimit, MaxValues)
		}
	}
	return nil
}

// baseName keeps the last element of a path, so that no path of the machine
// that runs the import enters the CBOM.
func baseName(s string) string {
	s = strings.TrimRight(strings.ToValidUTF8(s, "�"), `/\`)
	s = s[strings.LastIndexAny(s, `/\`)+1:]
	if len(s) > 255 {
		s = strings.ToValidUTF8(s[:255], "")
	}
	if s, _ = cleanString(s, false); s == "" {
		return unnamed
	}
	return s
}

// cleanStrings replaces control and invisible format characters in all
// strings below v: they can forge lines and reorder text in reports and
// terminals. Line breaks stay in descriptions.
func cleanStrings(rep *Report, v any, path string) {
	fix := func(s, p string, multiline bool) string {
		c, changed := cleanString(s, multiline)
		if changed {
			rep.change(p, "control or invisible characters replaced by U+FFFD")
		}
		return c
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			p := path + "/" + escape(k)
			if s, ok := t[k].(string); ok {
				t[k] = fix(s, p, k == "description")
			} else {
				cleanStrings(rep, t[k], p)
			}
		}
	case []any:
		for i := range t {
			p := path + "/" + strconv.Itoa(i)
			if s, ok := t[i].(string); ok {
				t[i] = fix(s, p, false)
			} else {
				cleanStrings(rep, t[i], p)
			}
		}
	}
}

func cleanString(s string, multiline bool) (string, bool) {
	bad := func(r rune) bool {
		if multiline && (r == '\n' || r == '\r' || r == '\t') {
			return false
		}
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}
	if strings.IndexFunc(s, bad) < 0 {
		return s, false
	}
	return strings.Map(func(r rune) rune {
		if bad(r) {
			return utf8.RuneError
		}
		return r
	}, s), true
}

func escape(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
}
