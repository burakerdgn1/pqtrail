# 034-webcrypto-derive-hkdf

Tests `const { subtle } = globalThis.crypto` and HKDF `deriveKey` into an HMAC SHA-256 key (HKDF-SHA-256 + HMAC-SHA-256).
The `importKey(..., 'HKDF', ...)` base key is not counted.
