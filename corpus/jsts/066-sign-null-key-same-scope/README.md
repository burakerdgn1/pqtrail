# 066-sign-null-key-same-scope

Tests `sign(null, ...)` / `verify(null, ...)` with a key generated in the same function: Ed25519, ECDSA-P-256 and RSASSA-PKCS1 (Node's default RSA padding, hash not stated).
Compare `013`: there the key lives in an outer scope and stays UNRESOLVED.
