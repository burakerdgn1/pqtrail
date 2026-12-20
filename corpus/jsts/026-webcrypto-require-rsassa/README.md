# 026-webcrypto-require-rsassa

Tests `require('crypto').webcrypto` destructured to `subtle`: `importKey` with RSASSA-PKCS1-v1_5 + SHA-256 and `sign('RSASSA-PKCS1-v1_5', ...)`.
importKey names the hash, sign does not (family-level name `RSASSA-PKCS1`).
