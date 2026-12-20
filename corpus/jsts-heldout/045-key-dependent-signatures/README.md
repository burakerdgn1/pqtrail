# 045-key-dependent-signatures

Category: unresolved. The public key is read from a file chosen at run time, so the signature scheme cannot be known: one-shot `verify`, `createVerify` with a bare digest, and JWT verification without `algorithms`.
`verifier.verify` and `createPublicKey` are not counted.
