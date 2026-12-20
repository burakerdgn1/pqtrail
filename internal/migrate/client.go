package migrate

import (
	"fmt"
	"strings"
)

// SelectClient returns a model-independent client. Mode "auto" uses the local
// model when http://127.0.0.1 answers, otherwise the rule-based recommender.
func SelectClient(cfg ClientConfig) (Client, error) {
	mode := strings.TrimSpace(cfg.Mode)
	if mode == "" {
		mode = "auto"
	}
	url := cfg.OllamaURL
	if url == "" {
		url = defaultOllamaURL
	}
	model := cfg.Model
	if model == "" {
		model = defaultModel
	}
	switch mode {
	case "rules":
		return NewRules(), nil
	case "fake":
		return NewFake(), nil
	case "ollama":
		return NewOllama(url, model)
	case "auto":
		if _, err := loopbackURL(url); err != nil {
			return nil, err
		}
		if ollamaReachable(url) {
			return NewOllama(url, model)
		}
		return NewRules(), nil
	default:
		return nil, fmt.Errorf("%w: client mode %q", ErrInvalid, mode)
	}
}
