// Package approval evaluates risk-acceptance and action approvals (F4-4).
//
// Human statements (request, approval, revocation) are DSSE envelopes signed
// by one trust approver's Ed25519 and ML-DSA-65 keys. Consumption statements
// are signed by the transparency log key. Evaluate does not read the wall
// clock; evidence time is Input.Time.
//
// BindPatch, CheckPatch, and ApplyAllowed gate a migration patch on a
// single-use action approval whose parametersDigest is the SHA-256 of the
// patch bytes. ApplyAllowed does not treat a caller-supplied status as
// proof of consumption. It returns allow or deny and does not write files.
package approval
