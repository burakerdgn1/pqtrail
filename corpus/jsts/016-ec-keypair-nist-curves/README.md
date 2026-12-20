# 016-ec-keypair-nist-curves

Tests `generateKeyPairSync('ec', { namedCurve })` with OpenSSL curve names `prime256v1` (P-256) and `secp384r1` (P-384).
EC key generation maps to ECDSA-<curve> (see CONVENTIONS.md).
