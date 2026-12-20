package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pqtrail/internal/playbook"
)

// Propose matches findings to playbooks and writes a patch under Out.
// It does not change the repository working tree.
func Propose(ctx context.Context, opts Options) (*Result, error) {
	return propose(ctx, opts, true)
}

// ProposeNoFallback is Propose without substituting the rule recommender.
// A model measurement uses this so a failed model reply is not hidden.
func ProposeNoFallback(ctx context.Context, opts Options) (*Result, error) {
	return propose(ctx, opts, false)
}

func propose(ctx context.Context, opts Options, fallback bool) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := resolveRepo(opts.Repo)
	if err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = NewRules()
	}
	files, err := readRepoFiles(root)
	if err != nil {
		return nil, err
	}
	res := &Result{Client: opts.Client.Name(), UntrustedRepo: true}
	working := cloneFiles(files)
	var notes []string
	for _, finding := range opts.Findings {
		book, ok := playbook.Match(playbook.Finding{
			RuleID:    finding.RuleID,
			AssetName: finding.AssetName,
			Primitive: finding.Primitive,
			Family:    finding.Family,
		}, opts.Playbooks)
		if !ok {
			res.Unmatched = append(res.Unmatched, finding)
			continue
		}
		req := Request{Playbook: *book, Finding: finding, Files: working}
		prop, err := opts.Client.Propose(ctx, req)
		if err != nil || (opts.Client.Name() != ClientRules && !usablePatch(prop.Patch)) {
			if !fallback || opts.Client.Name() == ClientRules {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("%w: unusable patch", ErrClient)
			}
			prop, err = NewRules().Propose(ctx, req)
			if err != nil {
				return nil, err
			}
			res.Client = ClientRules
		}
		if looksSecret(prop.Patch) || looksSecret(prop.Notes) {
			return nil, fmt.Errorf("%w: proposal contained secret material", ErrInvalid)
		}
		if strings.TrimSpace(prop.Patch) != "" {
			next, err := applyPatchToFiles(working, []byte(prop.Patch))
			if err != nil {
				if !fallback || opts.Client.Name() == ClientRules {
					return nil, err
				}
				prop, err = NewRules().Propose(ctx, req)
				if err != nil {
					return nil, err
				}
				res.Client = ClientRules
				if looksSecret(prop.Patch) || looksSecret(prop.Notes) {
					return nil, fmt.Errorf("%w: proposal contained secret material", ErrInvalid)
				}
				next, err = applyPatchToFiles(working, []byte(prop.Patch))
				if err != nil {
					return nil, err
				}
			}
			working = next
		}
		res.Proposals = append(res.Proposals, prop)
		if prop.Notes != "" {
			notes = append(notes, prop.Notes)
		}
	}
	res.Patch = diffFiles(files, working)
	res.Notes = strings.Join(notes, "\n")
	if opts.Out != "" {
		if err := os.MkdirAll(opts.Out, 0o750); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if err := os.WriteFile(filepath.Join(opts.Out, "patch.diff"), res.Patch, 0o644); err != nil { //nolint:gosec // G306: operator output
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		raw, err := json.MarshalIndent(map[string]any{
			"client":        res.Client,
			"untrustedRepo": res.UntrustedRepo,
			"notes":         res.Notes,
			"patchDigest":   digestOf(res.Patch),
		}, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		raw = append(raw, '\n')
		if err := os.WriteFile(filepath.Join(opts.Out, "proposal.json"), raw, 0o644); err != nil { //nolint:gosec // G306: operator output
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	return res, nil
}

func cloneFiles(files []UntrustedFile) []UntrustedFile {
	out := make([]UntrustedFile, len(files))
	copy(out, files)
	return out
}

func applyPatchToFiles(files []UntrustedFile, patch []byte) ([]UntrustedFile, error) {
	parsed, err := ParsePatch(patch)
	if err != nil {
		return nil, err
	}
	byPath := map[string]int{}
	for i, f := range files {
		byPath[f.Path] = i
	}
	out := cloneFiles(files)
	for _, p := range parsed {
		i, ok := byPath[p.Path]
		if !ok {
			if !p.Create {
				return nil, fmt.Errorf("%w: %s is not in the repository", ErrPatch, p.Path)
			}
			next, err := applyPatchToContent("", p)
			if err != nil {
				return nil, err
			}
			out = append(out, UntrustedFile{Path: p.Path, Content: next, Untrusted: true})
			byPath[p.Path] = len(out) - 1
			continue
		}
		next, err := applyPatchToContent(out[i].Content, p)
		if err != nil {
			return nil, err
		}
		out[i].Content = next
	}
	return out, nil
}

func diffFiles(before, after []UntrustedFile) []byte {
	orig := map[string]string{}
	for _, f := range before {
		orig[f.Path] = f.Content
	}
	cur := map[string]string{}
	for _, f := range after {
		cur[f.Path] = f.Content
	}
	var b strings.Builder
	for _, path := range sortedKeys(cur) {
		if orig[path] == cur[path] {
			continue
		}
		if orig[path] == "[redacted untrusted secret file]" || cur[path] == "[redacted untrusted secret file]" {
			continue
		}
		b.WriteString(unifiedDiff(path, orig[path], cur[path]))
	}
	return []byte(b.String())
}

func usablePatch(patch string) bool {
	if strings.TrimSpace(patch) == "" {
		return false
	}
	_, err := ParsePatch([]byte(patch))
	return err == nil
}

func digestOf(b []byte) string {
	return approvalDigest(b)
}
