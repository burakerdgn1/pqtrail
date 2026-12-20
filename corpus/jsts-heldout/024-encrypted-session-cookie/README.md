# 024-encrypted-session-cookie

Category: jose. Signed and encrypted cookies. `setProtectedHeader` is the third call of the chain; the occurrence starts at `new`.

Contract gap: JWE (`EncryptJWT`, `jwtDecrypt`) is not in the CONVENTIONS table. `alg: dir` uses the key directly (no key management algorithm), so each JWE call is one AES-256-GCM occurrence.
