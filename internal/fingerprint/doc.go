// Package fingerprint computes finding fingerprints (ADR 0009 §2).
//
// A fingerprint is the SHA-256 of the RFC 8785 encoding of the asset bom-ref,
// the rule id, the rule's content hash and the location multiset. Line numbers
// are not part of it. The same inputs produce the same fingerprint.
package fingerprint
