// Package evidence: in-toto statements, DSSE envelopes, hybrid Ed25519 + ML-DSA-65 signatures, Tessera log and verification.
//
// # Stable API (used by cmd/pqtrail)
//
// Keys (ADR 0006):
//
//	GenerateKeys(dir) error                       // default origin "pqtrail.local/log"
//	GenerateKeysWithOrigin(dir, origin) error     // refuses to overwrite (ErrKeysExist)
//	LoadSigner(dir) (*Signer, error)              // private files must be 0600 or stricter
//	LoadVerifier(dir) (*Verifier, error)          // reads only *.pub and checkpoint.vkey
//
// Files: ed25519.key (PKCS#8 PEM), ed25519.pub (PKIX PEM), mldsa65.key (PEM,
// 32-byte FIPS 204 seed), mldsa65.pub (PEM, raw 1952-byte key),
// checkpoint.key / checkpoint.vkey (golang.org/x/mod/sumdb/note Ed25519 keys,
// key name = log origin). Key IDs: "ed25519:"+hex(sha256(pub))[:32] and
// "mldsa65:"+hex(sha256(pub))[:32].
//
// Statements (ADR 0005):
//
//	NewStatement(predicateType, subjects, predicate) (*Statement, error)
//	NewCBOMStatement(cbomDigest, CBOMPredicate)
//	NewEvaluationStatement(resultDigest, cbomDigest, EvaluationPredicate)
//	NewReportStatement(reportDigest, resultDigest, ReportPredicate)
//	ParseStatement(data) (*Statement, error)
//
// Digests are passed as "sha256:<hex>"; subjects carry bare hex. Subject
// names: "cbom", "evaluation-result", "report". The evaluation statement has
// subjects {evaluation-result, cbom}; the report statement {report,
// evaluation-result}. That is the chain VerifyBundle checks.
//
// DSSE:
//
//	Sign(*Signer, *Statement) (*Envelope, error)
//	VerifyEnvelope(*Verifier, *Envelope) (*Statement, error)
//	ParseEnvelope(data) (*Envelope, error); (*Envelope).Marshal()
//
// Each envelope carries an Ed25519 and an ML-DSA-65 signature over
// PAE(payloadType, payload). ML-DSA uses the empty FIPS 204 context
// (MLDSAContext): PAE already domain-separates. Verification requires both
// (AND); a duplicate signature for a required key ID is rejected; signatures
// with unknown key IDs are ignored and never count.
//
// Log (ADR 0007):
//
//	OpenLog(ctx, dir, signer) (*Log, error)
//	(*Log).Append / AppendEnvelope(ctx, ...) (index, error)   // synchronous
//	(*Log).Proof(ctx, index) (*InclusionProof, error)         // vs current checkpoint
//	(*Log).Checkpoint(ctx); (*Log).Close(ctx)
//
// Log entries are the canonical envelope bytes ((*Envelope).Marshal: compact
// JSON of the struct). The log is Tessera's POSIX driver (C2SP tlog-tiles,
// signed-note checkpoints, signed with Ed25519 and ML-DSA-65); Append blocks until a checkpoint covering the
// entry has been published.
//
// Bundle:
//
//	BuildBundle(ctx, log, []BundleInput, artifacts, cosigners...) ([]byte, error)
//	BuildDecisionBundle(ctx, log, inputs, artifacts, decisions, trust, cosigners...) ([]byte, error)
//	DecisionsDigest(leafHashes) (string, error)
//	ParseBundle(data) (*Bundle, error)
//	VerifyBundle(ctx, bundleBytes, logDir, verifier) (*Verified, error)
//	verifier.WithWitness(vkey)  // require a trusted witness time (ADR 0010)
//	verifier.AllowLegacy()      // also accept pqtrail-bundle/v0.1
//
// bundle.json must be byte-identical to its canonical encoding (compact JSON,
// sorted map keys, trailing newline). v0.1 and v0.2 contain exactly the
// entries cbom, evaluation, report in this order. v0.3
// (pqtrail-bundle/v0.3) appends decision-0..decision-N and raw trust-chain
// envelopes. Decision entries are logged like the others but signed by
// approver keys; VerifyBundle does not check those signatures with the log
// key. The report predicate's decisionsDigest must match DecisionsDigest of
// the decision leaf hashes. A v0.3 bundle may carry entry_checkpoints: older
// cosigned checkpoints that show when a consumption was in the log at the
// latest. A verifier from before they existed rejects such a bundle. v0.4 is
// v0.3 with a consumption that has a use id; older verifiers reject it. Trust blobs are not parsed as envelopes.
// Verified lists the verified statements, digests, artifacts and both
// checkpoints. Parse/verification failures wrap an Err* sentinel from errors.go.
package evidence
