// Package playbook loads versioned migration playbooks and matches them to
// policy findings.
//
// A playbook names the rule id it covers, the source document and section,
// the target algorithm, the file types a change may touch, the same steps
// for an agent and for a human, and an acceptance test. It does not generate
// code. A finding that matches no playbook stays unmatched; Match returns
// no steps for it.
//
// Playbook files are strict JSON (schema pqtrail-playbook/v0.1). Unknown
// fields, trailing data, YAML, and incomplete documents are rejected.
package playbook
