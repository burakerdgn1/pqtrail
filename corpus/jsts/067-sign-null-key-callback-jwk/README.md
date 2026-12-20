# 067-sign-null-key-callback-jwk

Tests `sign(null, ...)` / `verify(null, ...)` with the callback parameters of `generateKeyPair`, a public key derived by `createPublicKey(privateKey)` and a constant JWK.
`createPublicKey` itself is key loading and not an occurrence.
