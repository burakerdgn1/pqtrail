package playbook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// SchemaV01 is the only playbook schema this package accepts.
const SchemaV01 = "pqtrail-playbook/v0.1"

const (
	maxPlaybookBytes = 1 << 20
	maxPlaybooks     = 256
	maxSteps         = 64
	maxTextBytes     = 8 << 10
	maxListItems     = 64
)

var (
	idRE       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionRE  = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
	ruleIDRE   = regexp.MustCompile(`^[A-Z][A-Z0-9._-]{0,79}$`)
	fileTypeRE = regexp.MustCompile(`^\.[A-Za-z0-9][A-Za-z0-9._-]{0,15}$`)
	stepIDRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// Source cites a section of a normative document.
type Source struct {
	Document string `json:"document"`
	Version  string `json:"version"`
	Section  string `json:"section"`
	Page     string `json:"page"`
}

// Target is the algorithm or protocol the playbook migrates toward.
type Target struct {
	Algorithms []string `json:"algorithms"`
	Source     Source   `json:"source"`
}

// MatchSpec narrows a rule-id match. Empty fields are ignored.
type MatchSpec struct {
	RSASignature bool `json:"rsaSignature,omitempty"`
}

// Step is one instruction shared by an agent and a human.
type Step struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Acceptance is the check that the migration is done. It is not code.
type Acceptance struct {
	Description   string   `json:"description"`
	AbsentRuleIDs []string `json:"absentRuleIds"`
}

// Playbook is one versioned migration playbook.
type Playbook struct {
	Schema     string     `json:"schema"`
	ID         string     `json:"id"`
	Version    string     `json:"version"`
	RuleIDs    []string   `json:"ruleIds"`
	Match      MatchSpec  `json:"match,omitempty"`
	Source     Source     `json:"source"`
	Target     Target     `json:"target"`
	FileTypes  []string   `json:"fileTypes"`
	Steps      []Step     `json:"steps"`
	Acceptance Acceptance `json:"acceptance"`
}

// Finding is the subset of a policy finding used for playbook matching.
type Finding struct {
	RuleID    string
	AssetName string
	Primitive string
	Family    string
}

// Parse reads one playbook from strict JSON. It never panics on untrusted input.
func Parse(data []byte) (*Playbook, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrMalformed)
	}
	if len(data) > maxPlaybookBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, len(data))
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: input is not UTF-8", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Playbook
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := trailingJSON(dec); err != nil {
		return nil, err
	}
	if err := validate(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func trailingJSON(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: trailing data", ErrMalformed)
		}
		return fmt.Errorf("%w: trailing data: %w", ErrMalformed, err)
	}
	return nil
}

func validate(p *Playbook) error {
	if p.Schema != SchemaV01 {
		return fmt.Errorf("%w: schema %q", ErrInvalid, p.Schema)
	}
	if !idRE.MatchString(p.ID) {
		return fmt.Errorf("%w: id %q", ErrInvalid, p.ID)
	}
	if !versionRE.MatchString(p.Version) {
		return fmt.Errorf("%w: version %q", ErrInvalid, p.Version)
	}
	if err := requireRuleIDs("ruleIds", p.RuleIDs); err != nil {
		return err
	}
	if err := validateSource("source", p.Source); err != nil {
		return err
	}
	if err := requireStrings("target.algorithms", p.Target.Algorithms); err != nil {
		return err
	}
	if err := validateSource("target.source", p.Target.Source); err != nil {
		return err
	}
	if err := requireFileTypes(p.FileTypes); err != nil {
		return err
	}
	if err := validateSteps(p.Steps); err != nil {
		return err
	}
	if err := requireText("acceptance.description", p.Acceptance.Description); err != nil {
		return err
	}
	if err := requireRuleIDs("acceptance.absentRuleIds", p.Acceptance.AbsentRuleIDs); err != nil {
		return err
	}
	return nil
}

func validateSource(field string, s Source) error {
	if err := requireText(field+".document", s.Document); err != nil {
		return err
	}
	if err := requireText(field+".version", s.Version); err != nil {
		return err
	}
	if err := requireText(field+".section", s.Section); err != nil {
		return err
	}
	if s.Page != "" {
		if err := requireText(field+".page", s.Page); err != nil {
			return err
		}
	}
	return nil
}

func validateSteps(steps []Step) error {
	if len(steps) == 0 {
		return fmt.Errorf("%w: steps is empty", ErrInvalid)
	}
	if len(steps) > maxSteps {
		return fmt.Errorf("%w: too many steps", ErrInvalid)
	}
	seen := map[string]bool{}
	for i, s := range steps {
		if !stepIDRE.MatchString(s.ID) {
			return fmt.Errorf("%w: steps[%d].id %q", ErrInvalid, i, s.ID)
		}
		if seen[s.ID] {
			return fmt.Errorf("%w: duplicate step id %q", ErrInvalid, s.ID)
		}
		seen[s.ID] = true
		if err := requireText(fmt.Sprintf("steps[%d].text", i), s.Text); err != nil {
			return err
		}
	}
	return nil
}

func requireRuleIDs(field string, ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("%w: %s is empty", ErrInvalid, field)
	}
	if len(ids) > maxListItems {
		return fmt.Errorf("%w: %s is too long", ErrInvalid, field)
	}
	seen := map[string]bool{}
	for i, id := range ids {
		if !ruleIDRE.MatchString(id) {
			return fmt.Errorf("%w: %s[%d] %q", ErrInvalid, field, i, id)
		}
		if seen[id] {
			return fmt.Errorf("%w: duplicate %s %q", ErrInvalid, field, id)
		}
		seen[id] = true
	}
	return nil
}

func requireStrings(field string, items []string) error {
	if len(items) == 0 {
		return fmt.Errorf("%w: %s is empty", ErrInvalid, field)
	}
	if len(items) > maxListItems {
		return fmt.Errorf("%w: %s is too long", ErrInvalid, field)
	}
	seen := map[string]bool{}
	for i, item := range items {
		if err := requireText(fmt.Sprintf("%s[%d]", field, i), item); err != nil {
			return err
		}
		if seen[item] {
			return fmt.Errorf("%w: duplicate %s %q", ErrInvalid, field, item)
		}
		seen[item] = true
	}
	return nil
}

func requireFileTypes(items []string) error {
	if len(items) == 0 {
		return fmt.Errorf("%w: fileTypes is empty", ErrInvalid)
	}
	if len(items) > maxListItems {
		return fmt.Errorf("%w: fileTypes is too long", ErrInvalid)
	}
	seen := map[string]bool{}
	for i, item := range items {
		if !fileTypeRE.MatchString(item) {
			return fmt.Errorf("%w: fileTypes[%d] %q", ErrInvalid, i, item)
		}
		if seen[item] {
			return fmt.Errorf("%w: duplicate fileTypes %q", ErrInvalid, item)
		}
		seen[item] = true
	}
	return nil
}

func requireText(field, s string) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalid, field)
	}
	if len(s) > maxTextBytes {
		return fmt.Errorf("%w: %s is too long", ErrInvalid, field)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not UTF-8", ErrInvalid, field)
	}
	return nil
}

// LoadDir reads every *.json playbook in dir. Other files are ignored.
// Duplicate ids are rejected. The result is sorted by id.
func LoadDir(dir string) ([]Playbook, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty directory", ErrInvalid)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	var books []Playbook
	seen := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s is a symlink", ErrInvalid, name)
		}
		path := filepath.Join(dir, name)
		info, err := e.Info()
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrMalformed, name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, name)
		}
		if info.Size() > maxPlaybookBytes {
			return nil, fmt.Errorf("%w: %s", ErrTooLarge, name)
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: path is a directory entry under the caller-supplied playbook dir
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrMalformed, name, err)
		}
		p, err := Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if prev, ok := seen[p.ID]; ok {
			return nil, fmt.Errorf("%w: duplicate id %q in %s and %s", ErrInvalid, p.ID, prev, name)
		}
		seen[p.ID] = name
		books = append(books, *p)
		if len(books) > maxPlaybooks {
			return nil, fmt.Errorf("%w: too many playbooks", ErrInvalid)
		}
	}
	sortPlaybooks(books)
	return books, nil
}

func sortPlaybooks(books []Playbook) {
	for i := 1; i < len(books); i++ {
		j := i
		for j > 0 && books[j].ID < books[j-1].ID {
			books[j], books[j-1] = books[j-1], books[j]
			j--
		}
	}
}
