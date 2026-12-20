package fingerprint

import (
	"strings"

	"pqtrail/internal/cbom"
)

// propSPKI is the bare or sha256:-prefixed SubjectPublicKeyInfo digest
// written by the key and image scanners.
const propSPKI = "pqtrail:spkiSHA256"

// FromComponent builds the location multiset for c.
// An imported asset, a missing digest, or any shape this package does not
// know is ErrUnhashable with a specific reason. Occurrences are kept as a
// multiset: two identical occurrences produce two locations.
func FromComponent(c cbom.Component) ([]Location, error) {
	if hasSource(&c, "import") {
		return nil, unhashable("import")
	}
	switch {
	case hasSource(&c, "jsts") || hasSnippetPrefix(&c):
		return codeLocations(&c)
	case hasSource(&c, "keyfile"):
		return keyfileLocations(&c)
	case hasSource(&c, "tls"):
		return tlsLocations(&c)
	case hasSource(&c, "image"):
		return imageLocations(&c)
	default:
		return nil, unhashable("unsupported shape")
	}
}

func hasSource(c *cbom.Component, value string) bool {
	for _, p := range c.Properties {
		if p.Name == cbom.PropSource && p.Value == value {
			return true
		}
	}
	return false
}

func hasSnippetPrefix(c *cbom.Component) bool {
	if c.Evidence == nil {
		return false
	}
	for _, o := range c.Evidence.Occurrences {
		for _, tok := range strings.Fields(o.AdditionalContext) {
			if strings.HasPrefix(tok, "pqtrail:snippet=") {
				return true
			}
		}
	}
	return false
}

func occurrences(c *cbom.Component) ([]cbom.Occurrence, error) {
	if c.Evidence == nil || len(c.Evidence.Occurrences) == 0 {
		return nil, unhashable("missing occurrences")
	}
	return c.Evidence.Occurrences, nil
}

func codeLocations(c *cbom.Component) ([]Location, error) {
	occs, err := occurrences(c)
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(occs))
	for _, o := range occs {
		dig, err := snippetDigest(o.AdditionalContext)
		if err != nil {
			return nil, err
		}
		out = append(out, CodeLocation{Path: o.Location, Snippet: dig})
	}
	return out, nil
}

func isCertificate(c *cbom.Component) bool {
	return c.CryptoProperties != nil && c.CryptoProperties.AssetType == "certificate"
}

func certificateOf(c *cbom.Component) (string, error) {
	if c.CryptoProperties == nil || c.CryptoProperties.Extra == nil {
		return "", unhashable("missing certificate fingerprint")
	}
	raw, ok := c.CryptoProperties.Extra["certificateProperties"]
	if !ok {
		return "", unhashable("missing certificate fingerprint")
	}
	return certDigest(raw)
}

func spkiOf(c *cbom.Component) (string, error) {
	return normalizeDigest(c.Prop(propSPKI), "spki")
}

func keyfileLocations(c *cbom.Component) ([]Location, error) {
	occs, err := occurrences(c)
	if err != nil {
		return nil, err
	}
	if isCertificate(c) {
		dig, err := certificateOf(c)
		if err != nil {
			return nil, err
		}
		out := make([]Location, 0, len(occs))
		for _, o := range occs {
			out = append(out, CertLocation{Path: o.Location, Cert: dig})
		}
		return out, nil
	}
	dig, err := spkiOf(c)
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(occs))
	for _, o := range occs {
		out = append(out, SPKILocation{Path: o.Location, SPKI: dig})
	}
	return out, nil
}

func tlsLocations(c *cbom.Component) ([]Location, error) {
	occs, err := occurrences(c)
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(occs))
	for _, o := range occs {
		out = append(out, TLSLocation{Endpoint: o.Location, ServerName: serverName(o.AdditionalContext)})
	}
	return out, nil
}

func serverName(additionalContext string) string {
	for _, tok := range strings.Fields(additionalContext) {
		if name, ok := strings.CutPrefix(tok, "sni="); ok {
			return name
		}
	}
	return ""
}

func imageLocations(c *cbom.Component) ([]Location, error) {
	occs, err := occurrences(c)
	if err != nil {
		return nil, err
	}
	type split struct{ image, path string }
	parts := make([]split, len(occs))
	for i, o := range occs {
		image, path, ok := strings.Cut(o.Location, "!/")
		if !ok || image == "" || path == "" {
			return nil, unhashable("malformed image location")
		}
		parts[i] = split{image, path}
	}
	var dig string
	if isCertificate(c) {
		dig, err = certificateOf(c)
	} else {
		dig, err = spkiOf(c)
	}
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(parts))
	for _, p := range parts {
		out = append(out, ImageLocation{Image: p.image, Path: p.path, Fingerprint: dig})
	}
	return out, nil
}
