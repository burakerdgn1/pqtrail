# 013-one-shot-sign-ed25519

Tests `generateKeyPairSync('ed25519')` and the one-shot `sign(null, ...)` / `verify(null, ...)`.
One-shot sign/verify take the algorithm from the key object; key provenance is not tracked, so they are UNRESOLVED (primitive signature).
