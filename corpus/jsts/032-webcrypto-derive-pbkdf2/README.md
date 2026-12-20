# 032-webcrypto-derive-pbkdf2

Tests `deriveKey` with PBKDF2/SHA-256 into an AES-GCM 256 key: one call, two occurrences (PBKDF2-HMAC-SHA-256 and AES-256-GCM) at the same position.
The `importKey(..., 'PBKDF2', ...)` of the password base key is not counted.
