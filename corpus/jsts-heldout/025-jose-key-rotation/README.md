# 025-jose-key-rotation

Category: jose. Key ring with rotation; JWS names are members of a local enum. `generateKeyPair` here is jose's, not node:crypto's. Its name comes from the JWS alg, per CONVENTIONS section 5.
`calculateJwkThumbprint` and `exportJWK` name no algorithm and are not counted.

Contract gap: enum members (see 006), and `modulusLength` in jose's `generateKeyPair` is not reflected in the name.
