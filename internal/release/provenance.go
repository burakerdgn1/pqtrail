package release

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	predicateSLSA = "https://slsa.dev/provenance/v1"
	buildType     = "https://pqtrail.dev/local-snapshot/v0.1"
)

// ProvenanceInput is the local snapshot identity bound into the statement.
type ProvenanceInput struct {
	Commit    string
	Builder   string
	Artifacts []string
}

type statement struct {
	Type          string        `json:"_type"`
	Subject       []subject     `json:"subject"`
	PredicateType string        `json:"predicateType"`
	Predicate     slsaPredicate `json:"predicate"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type slsaPredicate struct {
	BuildDefinition buildDefinition `json:"buildDefinition"`
	RunDetails      runDetails      `json:"runDetails"`
}

type buildDefinition struct {
	BuildType            string              `json:"buildType"`
	ExternalParameters   map[string]string   `json:"externalParameters"`
	ResolvedDependencies []resolvedDep       `json:"resolvedDependencies"`
}

type resolvedDep struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest"`
}

type runDetails struct {
	Builder  builder  `json:"builder"`
	Metadata metadata `json:"metadata"`
}

type builder struct {
	ID string `json:"id"`
}

type metadata struct {
	InvocationID string `json:"invocationId"`
	StartedOn    string `json:"startedOn"`
}

// WriteProvenance writes a local SLSA provenance v1 statement.
// This is a local builder record, not a hosted SLSA Build Level 3 attestation.
func WriteProvenance(dest string, in ProvenanceInput) error {
	if in.Commit == "" || in.Builder == "" || len(in.Artifacts) == 0 {
		return fmt.Errorf("release: provenance needs commit, builder and artifacts")
	}
	st := statement{
		Type:          statementType,
		PredicateType: predicateSLSA,
		Predicate: slsaPredicate{
			BuildDefinition: buildDefinition{
				BuildType: buildType,
				ExternalParameters: map[string]string{
					"commit":  in.Commit,
					"builder": in.Builder,
				},
				ResolvedDependencies: []resolvedDep{{
					URI:    "git+local/pqtrail",
					Digest: map[string]string{"gitCommit": in.Commit},
				}},
			},
			RunDetails: runDetails{
				Builder: builder{ID: "https://pqtrail.dev/local-builder/" + in.Builder},
				Metadata: metadata{
					InvocationID: in.Commit,
					StartedOn:    time.Now().UTC().Format(time.RFC3339),
				},
			},
		},
	}
	for _, path := range in.Artifacts {
		sum, err := fileSHA256(path)
		if err != nil {
			return err
		}
		st.Subject = append(st.Subject, subject{
			Name:   filepath.Base(path),
			Digest: map[string]string{"sha256": sum},
		})
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(dest, raw, 0o644) //nolint:gosec // G306: public provenance file
}

// VerifyProvenance checks the statement type, commit and artifact digests.
func VerifyProvenance(provPath, commit, dir string) error {
	raw, err := os.ReadFile(provPath) //nolint:gosec // G304: operator-supplied provenance file
	if err != nil {
		return err
	}
	var st statement
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("release: provenance json: %w", err)
	}
	if st.Type != statementType || st.PredicateType != predicateSLSA {
		return fmt.Errorf("release: unexpected provenance type")
	}
	if st.Predicate.BuildDefinition.BuildType != buildType {
		return fmt.Errorf("release: unexpected build type")
	}
	got := st.Predicate.BuildDefinition.ExternalParameters["commit"]
	if got != commit {
		return fmt.Errorf("release: provenance commit %q, want %q", got, commit)
	}
	if len(st.Subject) == 0 {
		return fmt.Errorf("release: provenance has no subjects")
	}
	for _, sub := range st.Subject {
		if sub.Name == "" || stringsContainDotDot(sub.Name) {
			return fmt.Errorf("release: bad subject %q", sub.Name)
		}
		want := sub.Digest["sha256"]
		got, err := fileSHA256(filepath.Join(dir, sub.Name))
		if err != nil {
			return fmt.Errorf("release: %s: %w", sub.Name, err)
		}
		if got != want {
			return fmt.Errorf("release: provenance digest mismatch for %s", sub.Name)
		}
	}
	return nil
}

func stringsContainDotDot(name string) bool {
	return name == ".." || filepath.Base(name) != name
}
