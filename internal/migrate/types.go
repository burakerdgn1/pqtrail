package migrate

import "pqtrail/internal/playbook"

const (
	// ClientRules is the rule-based recommender.
	ClientRules = "rules"
	// ClientFake is the deterministic test double.
	ClientFake = "fake"
	// ClientOllama is the local Ollama client.
	ClientOllama = "ollama"

	defaultOllamaURL = "http://127.0.0.1:11434"
	defaultModel     = "qwen2.5-coder:7b"

	untrustedBegin = "UNTRUSTED_REPOSITORY_DATA_BEGIN"
	untrustedEnd   = "UNTRUSTED_REPOSITORY_DATA_END"

	maxFileBytes     = 1 << 20
	maxRepoFiles     = 4096
	maxPatchBytes    = 4 << 20
	maxFindingsBytes = 1 << 20
	maxFindings      = 4096
)

// Client proposes a patch for one playbook-matched finding.
type Client interface {
	Name() string
	Propose(ctx Context, req Request) (Proposal, error)
}

// Context is the subset of context.Context used by Client.Propose.
// It is an alias so tests can pass context.Background without importing
// a second name in every helper.
type Context = interface {
	Done() <-chan struct{}
	Err() error
}

// Finding is one policy finding the agent may migrate.
type Finding struct {
	RuleID    string
	AssetName string
	Primitive string
	Family    string
	Locations []string
}

// UntrustedFile is repository content. Untrusted is always true for repo files.
type UntrustedFile struct {
	Path      string
	Content   string
	Untrusted bool
}

// Request is the input to a Client.
type Request struct {
	Playbook playbook.Playbook
	Finding  Finding
	Files    []UntrustedFile
}

// Proposal is one client's suggested patch. Patch is a unified diff.
type Proposal struct {
	Client   string
	Playbook string
	Patch    string
	Notes    string
}

// Options configures Propose.
type Options struct {
	Repo      string
	Out       string
	Playbooks []playbook.Playbook
	Findings  []Finding
	Client    Client
}

// Result is a proposal that has not been applied.
type Result struct {
	Client        string
	UntrustedRepo bool
	Patch         []byte
	Notes         string
	Unmatched     []Finding
	Proposals     []Proposal
}

// ClientConfig selects a Client.
type ClientConfig struct {
	Mode      string
	OllamaURL string
	Model     string
}
