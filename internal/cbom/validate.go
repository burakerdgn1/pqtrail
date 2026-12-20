package cbom

import (
	"bytes"
	"embed"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"pqtrail/internal/jcs"
)

// SpecVersion is the only CycloneDX specification version pqtrail accepts.
const SpecVersion = "1.7"

const schemaBase = "http://cyclonedx.org/schema/"

//go:embed schema/bom-1.7.schema.json schema/cryptography-defs.schema.json schema/jsf-0.82.schema.json schema/spdx.schema.json
var schemaFS embed.FS

var schemaFiles = []string{
	"bom-1.7.schema.json",
	"cryptography-defs.schema.json",
	"jsf-0.82.schema.json",
	"spdx.schema.json",
}

var (
	schemaOnce sync.Once
	bomSchema  *jsonschema.Schema
	schemaErr  error
)

// offlineLoader refuses every URL that was not registered as a resource, so
// schema compilation can never touch the network or the file system.
type offlineLoader struct{}

func (offlineLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("cbom: schema resource %q is not embedded (offline)", url)
}

func compileSchema() (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.UseLoader(offlineLoader{})
	for _, name := range schemaFiles {
		data, err := schemaFS.ReadFile("schema/" + name)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("cbom: schema %s: %w", name, err)
		}
		if err := c.AddResource(schemaBase+name, doc); err != nil {
			return nil, fmt.Errorf("cbom: schema %s: %w", name, err)
		}
	}
	return c.Compile(schemaBase + "bom-1.7.schema.json")
}

func schema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() { bomSchema, schemaErr = compileSchema() })
	return bomSchema, schemaErr
}

// Validate checks raw against the embedded official CycloneDX 1.7 JSON
// schema. It additionally enforces strict JSON (as Parse does), the size
// limit and specVersion "1.7" (the schema itself accepts any string).
// Schema failures wrap *jsonschema.ValidationError.
func Validate(raw []byte) error {
	if len(raw) > MaxSize {
		return ErrTooLarge
	}
	if _, err := jcs.Canonicalize(raw); err != nil {
		return fmt.Errorf("cbom: %w", err)
	}
	sch, err := schema()
	if err != nil {
		return fmt.Errorf("cbom: compile schema: %w", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("cbom: %w", err)
	}
	if err := sch.Validate(doc); err != nil {
		return fmt.Errorf("cbom: schema validation: %w", err)
	}
	obj, _ := doc.(map[string]any)
	if v, _ := obj["specVersion"].(string); v != SpecVersion {
		return fmt.Errorf("cbom: specVersion %q, want %q", v, SpecVersion)
	}
	return nil
}
