// Package policy loads versioned Rego policy bundles from the repository's
// policy/ directory, computes their content digest and evaluates them against
// a CBOM with an embedded OPA engine (ADR 0004, contract S3 in
// docs/plan/F1.md).
package policy
