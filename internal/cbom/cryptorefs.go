package cbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
)

// RewriteCryptoRefs calls fn for every bom-ref inside cp (algorithmRef,
// signatureAlgorithmRef, subjectPublicKeyRef, cryptoRefArray, the algorithms of
// cipher suites and IKEv2 transforms, relatedCryptographicAssets) with its JSON
// pointer relative to cp. fn returns the new reference, or keep=false to
// remove it. References are visited in a fixed order.
func RewriteCryptoRefs(cp *CryptoProperties, fn func(pointer, ref string) (newRef string, keep bool, err error)) error {
	if cp == nil {
		return nil
	}
	w := refWalker{fn: fn}
	if err := w.extra(cp.Extra, ""); err != nil {
		return err
	}
	if r := cp.RelatedCryptoMaterialProperties; r != nil {
		return w.extra(r.Extra, "/relatedCryptoMaterialProperties")
	}
	return nil
}

type refWalker struct {
	fn      func(pointer, ref string) (string, bool, error)
	changed bool
}

// Members whose string value, or whose array's string elements, are bom-refs.
var refMembers = map[string]bool{"algorithmRef": true, "signatureAlgorithmRef": true, "subjectPublicKeyRef": true}

var refArrays = map[string]bool{
	"algorithms": true, "cryptoRefArray": true,
	"encr": true, "prf": true, "integ": true, "ke": true, "auth": true,
}

func isRefMember(key, parent string) bool {
	return refMembers[key] || key == "ref" && parent == "relatedCryptographicAssets" ||
		key == "algorithm" && refArrays[parent]
}

func (w *refWalker) extra(x Extra, path string) error {
	for _, k := range slices.Sorted(maps.Keys(x)) {
		dec := json.NewDecoder(bytes.NewReader(x[k]))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return errors.New("cbom: trailing data in extension member")
		}
		w.changed = false
		var out any
		var keep bool
		var err error
		if s, ok := v.(string); ok && isRefMember(k, "") {
			out, keep, err = w.ref(path+"/"+k, s)
		} else {
			out, keep, err = w.value(v, k, path+"/"+k)
		}
		if err != nil {
			return err
		}
		if !keep {
			delete(x, k)
			continue
		}
		if !w.changed {
			continue
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return err
		}
		x[k] = raw
	}
	return nil
}

func (w *refWalker) ref(path, s string) (any, bool, error) {
	n, keep, err := w.fn(path, s)
	if n != s || !keep {
		w.changed = true
	}
	return n, keep, err
}

// value rewrites v, the value of member key or an element of that array.
func (w *refWalker) value(v any, key, path string) (any, bool, error) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			var out any
			var keep bool
			var err error
			p := path + "/" + k
			if s, ok := t[k].(string); ok && isRefMember(k, key) {
				out, keep, err = w.ref(p, s)
				if err == nil && !keep && k == "ref" {
					return nil, false, nil // {type, ref} without ref says nothing
				}
			} else {
				out, keep, err = w.value(t[k], k, p)
			}
			if err != nil {
				return nil, false, err
			}
			if keep {
				t[k] = out
			} else {
				delete(t, k)
			}
		}
	case []any:
		out := t[:0]
		for i, e := range t {
			p := path + "/" + strconv.Itoa(i)
			var n any
			var keep bool
			var err error
			if s, ok := e.(string); ok && refArrays[key] {
				n, keep, err = w.ref(p, s)
			} else {
				n, keep, err = w.value(e, key, p)
			}
			if err != nil {
				return nil, false, err
			}
			if keep {
				out = append(out, n)
			}
		}
		return out, true, nil
	}
	return v, true, nil
}
