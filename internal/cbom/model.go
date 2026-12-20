package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
)

// Extra holds JSON members that the typed model does not know about. They
// are kept verbatim so that Parse followed by Marshal preserves them.
type Extra map[string]json.RawMessage

// BOM is the subset of a CycloneDX 1.7 BOM used by pqtrail. Every member not
// modelled here is kept in Extra.
type BOM struct {
	BOMFormat    string
	SpecVersion  string
	SerialNumber string
	Version      *int
	Metadata     *Metadata
	Components   []Component
	Dependencies []Dependency
	Extra        Extra
}

// Metadata is the BOM metadata; tools, timestamps etc. stay in Extra.
type Metadata struct {
	Component *Component
	Extra     Extra
}

// Component is a CycloneDX component (file, application, cryptographic-asset, ...).
type Component struct {
	Type             string
	BOMRef           string
	Name             string
	Version          string
	CryptoProperties *CryptoProperties
	Evidence         *Evidence
	Properties       []Property
	Extra            Extra
}

// CryptoProperties is components[].cryptoProperties.
type CryptoProperties struct {
	AssetType                       string
	AlgorithmProperties             *AlgorithmProperties
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties
	OID                             string
	Extra                           Extra
}

// AlgorithmProperties is cryptoProperties.algorithmProperties.
type AlgorithmProperties struct {
	Primitive                string
	AlgorithmFamily          string
	ParameterSetIdentifier   string
	Curve                    string // deprecated in 1.7; kept for input compatibility
	EllipticCurve            string
	Mode                     string
	Padding                  string
	ClassicalSecurityLevel   *int
	NistQuantumSecurityLevel *int
	Extra                    Extra
}

// RelatedCryptoMaterialProperties is cryptoProperties.relatedCryptoMaterialProperties.
// Value is key material; Normalize always removes it.
type RelatedCryptoMaterialProperties struct {
	Type  string
	Value *string
	Size  *int
	Extra Extra
}

// Evidence is components[].evidence.
type Evidence struct {
	Occurrences []Occurrence
	Extra       Extra
}

// Occurrence is evidence.occurrences[].
type Occurrence struct {
	BOMRef            string
	Location          string
	Line              *int
	Offset            *int
	Symbol            string
	AdditionalContext string
	Extra             Extra
}

// Property is a name/value pair.
type Property struct {
	Name  string
	Value string
	Extra Extra
}

// Dependency is dependencies[].
type Dependency struct {
	Ref       string
	DependsOn []string
	Provides  []string
	Extra     Extra
}

// field binds a JSON member name to a pointer into a typed struct.
type field struct {
	key string
	ptr any
}

func (b *BOM) fields() []field {
	return []field{
		{"bomFormat", &b.BOMFormat}, {"specVersion", &b.SpecVersion}, {"serialNumber", &b.SerialNumber},
		{"version", &b.Version}, {"metadata", &b.Metadata}, {"components", &b.Components},
		{"dependencies", &b.Dependencies},
	}
}

func (m *Metadata) fields() []field { return []field{{"component", &m.Component}} }

func (c *Component) fields() []field {
	return []field{
		{"type", &c.Type}, {"bom-ref", &c.BOMRef}, {"name", &c.Name}, {"version", &c.Version},
		{"cryptoProperties", &c.CryptoProperties}, {"evidence", &c.Evidence}, {"properties", &c.Properties},
	}
}

func (c *CryptoProperties) fields() []field {
	return []field{
		{"assetType", &c.AssetType}, {"algorithmProperties", &c.AlgorithmProperties},
		{"relatedCryptoMaterialProperties", &c.RelatedCryptoMaterialProperties}, {"oid", &c.OID},
	}
}

func (a *AlgorithmProperties) fields() []field {
	return []field{
		{"primitive", &a.Primitive}, {"algorithmFamily", &a.AlgorithmFamily},
		{"parameterSetIdentifier", &a.ParameterSetIdentifier}, {"curve", &a.Curve},
		{"ellipticCurve", &a.EllipticCurve}, {"mode", &a.Mode}, {"padding", &a.Padding},
		{"classicalSecurityLevel", &a.ClassicalSecurityLevel},
		{"nistQuantumSecurityLevel", &a.NistQuantumSecurityLevel},
	}
}

func (r *RelatedCryptoMaterialProperties) fields() []field {
	return []field{{"type", &r.Type}, {"value", &r.Value}, {"size", &r.Size}}
}

func (e *Evidence) fields() []field { return []field{{"occurrences", &e.Occurrences}} }

func (o *Occurrence) fields() []field {
	return []field{
		{"bom-ref", &o.BOMRef}, {"location", &o.Location}, {"line", &o.Line}, {"offset", &o.Offset},
		{"symbol", &o.Symbol}, {"additionalContext", &o.AdditionalContext},
	}
}

func (p *Property) fields() []field { return []field{{"name", &p.Name}, {"value", &p.Value}} }

func (d *Dependency) fields() []field {
	return []field{{"ref", &d.Ref}, {"dependsOn", &d.DependsOn}, {"provides", &d.Provides}}
}

// decodeObject decodes a JSON object into the given fields and returns the
// members that are not bound to any field. A JSON null is a no-op.
func decodeObject(data []byte, fields []field) (Extra, error) {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	for _, f := range fields {
		raw, ok := m[f.key]
		if !ok {
			continue
		}
		if err := json.Unmarshal(raw, f.ptr); err != nil {
			return nil, fmt.Errorf("member %q: %w", f.key, err)
		}
		delete(m, f.key)
	}
	if len(m) == 0 {
		return nil, nil
	}
	return Extra(m), nil
}

// encodeObject encodes extras plus all non-empty fields as a JSON object.
// Empty strings, nil pointers and empty slices are omitted.
func encodeObject(fields []field, extra Extra) ([]byte, error) {
	m := make(map[string]any, len(fields)+len(extra))
	for k, v := range extra {
		m[k] = v
	}
	for _, f := range fields {
		v := reflect.ValueOf(f.ptr).Elem()
		if v.IsZero() || (v.Kind() == reflect.Slice && v.Len() == 0) {
			continue
		}
		m[f.key] = v.Interface()
	}
	return json.Marshal(m)
}

// UnmarshalJSON implements json.Unmarshaler.
func (b *BOM) UnmarshalJSON(d []byte) (err error) { b.Extra, err = decodeObject(d, b.fields()); return }

// MarshalJSON implements json.Marshaler.
func (b BOM) MarshalJSON() ([]byte, error) { return encodeObject(b.fields(), b.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (m *Metadata) UnmarshalJSON(d []byte) (err error) {
	m.Extra, err = decodeObject(d, m.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (m Metadata) MarshalJSON() ([]byte, error) { return encodeObject(m.fields(), m.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (c *Component) UnmarshalJSON(d []byte) (err error) {
	c.Extra, err = decodeObject(d, c.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (c Component) MarshalJSON() ([]byte, error) { return encodeObject(c.fields(), c.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (c *CryptoProperties) UnmarshalJSON(d []byte) (err error) {
	c.Extra, err = decodeObject(d, c.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (c CryptoProperties) MarshalJSON() ([]byte, error) { return encodeObject(c.fields(), c.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (a *AlgorithmProperties) UnmarshalJSON(d []byte) (err error) {
	a.Extra, err = decodeObject(d, a.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (a AlgorithmProperties) MarshalJSON() ([]byte, error) { return encodeObject(a.fields(), a.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (r *RelatedCryptoMaterialProperties) UnmarshalJSON(d []byte) (err error) {
	r.Extra, err = decodeObject(d, r.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (r RelatedCryptoMaterialProperties) MarshalJSON() ([]byte, error) {
	return encodeObject(r.fields(), r.Extra)
}

// UnmarshalJSON implements json.Unmarshaler.
func (e *Evidence) UnmarshalJSON(d []byte) (err error) {
	e.Extra, err = decodeObject(d, e.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (e Evidence) MarshalJSON() ([]byte, error) { return encodeObject(e.fields(), e.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (o *Occurrence) UnmarshalJSON(d []byte) (err error) {
	o.Extra, err = decodeObject(d, o.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (o Occurrence) MarshalJSON() ([]byte, error) { return encodeObject(o.fields(), o.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (p *Property) UnmarshalJSON(d []byte) (err error) {
	p.Extra, err = decodeObject(d, p.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (p Property) MarshalJSON() ([]byte, error) { return encodeObject(p.fields(), p.Extra) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Dependency) UnmarshalJSON(b []byte) (err error) {
	d.Extra, err = decodeObject(b, d.fields())
	return
}

// MarshalJSON implements json.Marshaler.
func (d Dependency) MarshalJSON() ([]byte, error) { return encodeObject(d.fields(), d.Extra) }

// Prop returns the value of the first property called name, or "".
func (c *Component) Prop(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// SetProp sets property name to value, replacing all existing properties of
// that name.
func (c *Component) SetProp(name, value string) {
	out := c.Properties[:0:0]
	for _, p := range c.Properties {
		if p.Name != name {
			out = append(out, p)
		}
	}
	c.Properties = append(out, Property{Name: name, Value: value})
}

// CryptoAssets returns the top-level components of type cryptographic-asset.
// The returned slice shares nothing with b's slice header but elements are
// shallow copies.
func CryptoAssets(b *BOM) []Component {
	if b == nil {
		return nil
	}
	var out []Component
	for _, c := range b.Components {
		if c.Type == TypeCryptoAsset {
			out = append(out, c)
		}
	}
	return out
}

// Well-known component types and pqtrail property names.
const (
	TypeCryptoAsset = "cryptographic-asset"
	TypeFile        = "file"

	PropResolution    = "pqtrail:resolution"
	PropAPI           = "pqtrail:api"
	PropKeySize       = "pqtrail:keySize"
	PropValueRedacted = "pqtrail:valueRedacted"

	// PropSource names the kind of scanner that reported an asset (jsts,
	// keyfile, tls, image, import). It is not part of the asset's identity;
	// after a merge an asset has one such property per source.
	PropSource = "pqtrail:source"
	// PropContext marks test code (see internal/context).
	PropContext = "pqtrail:context"
	// PropConflictPrefix + member name holds, once per value, the canonical
	// JSON of all values that merged components had for that member.
	PropConflictPrefix = "pqtrail:merge.conflict."
)
