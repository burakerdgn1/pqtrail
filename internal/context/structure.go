package bomcontext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// shape describes the allowed members of a JSON object. A member maps to the
// shape of its value: nil for a scalar, or a nested shape. list marks an
// array whose elements have the nested shape.
type shape struct {
	members map[string]*shape
	list    *shape
}

var (
	scalar        = (*shape)(nil)
	settingsShape = map[string]*shape{
		"criticality": scalar, "dataShelfLifeYears": scalar, "migrationYears": scalar,
	}
	ruleShape = func() map[string]*shape {
		m := map[string]*shape{"glob": scalar}
		for k, v := range settingsShape {
			m[k] = v
		}
		return m
	}()
	fileShape = &shape{members: map[string]*shape{
		"version":           scalar,
		"quantumThreatYear": scalar,
		"testCode":          scalar,
		"organization":      {members: map[string]*shape{"sector": scalar, "protectionNeed": scalar}},
		"defaults":          {members: settingsShape},
		"rules":             {list: &shape{members: ruleShape}},
	}}
)

// checkStructure walks raw as a token stream and rejects what
// encoding/json would silently accept: duplicate members, member names that
// differ only in case, nulls, empty strings, and trailing data. Types are checked later by
// decoding.
func checkStructure(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walk(dec, fileShape, "$", 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

const maxDepth = 8

func walk(dec *json.Decoder, sh *shape, path string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: nested too deeply", path)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if tok == nil {
		return fmt.Errorf("%s: null is not allowed", path)
	}
	d, isDelim := tok.(json.Delim)
	switch {
	case sh == nil:
		if isDelim {
			return fmt.Errorf("%s: expected a scalar", path)
		}
		if tok == "" {
			// "" would be read as "not set"; make the operator leave it out.
			return fmt.Errorf("%s: empty string is not allowed", path)
		}
		return nil
	case sh.list != nil:
		if !isDelim || d != '[' {
			return fmt.Errorf("%s: expected an array", path)
		}
		for i := 0; dec.More(); i++ {
			if err := walk(dec, sh.list, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ']'
		return err
	default:
		if !isDelim || d != '{' {
			return fmt.Errorf("%s: expected an object", path)
		}
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			k, _ := kt.(string)
			sub, ok := sh.members[k]
			if !ok {
				return fmt.Errorf("%s: unknown member %q", path, k)
			}
			if seen[k] {
				return fmt.Errorf("%s: duplicate member %q", path, k)
			}
			seen[k] = true
			if err := walk(dec, sub, path+"."+k, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}
}
