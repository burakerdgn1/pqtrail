# 033-webcrypto-derive-ecdh

Tests ECDH: `generateKey` on P-384 (ECDH-P-384) and `deriveKey({ name: 'ECDH', public })` into AES-GCM 128.
deriveKey yields `ECDH` (curve lives in the key) and `AES-128-GCM` at the same position.
