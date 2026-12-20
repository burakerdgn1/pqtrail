# 025-webcrypto-globalthis-ecdsa

Tests `globalThis.crypto.subtle.generateKey` (ECDSA P-256) and `sign` with `{ name: 'ECDSA', hash: 'SHA-256' }`.
The sign call does not name the curve (it lives in the key), so its name is the family-level `ECDSA`.
