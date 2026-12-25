# 021-sodium-wrappers

libsodium-wrappers: `crypto_auth` is HMAC-SHA-512-256; `crypto_generichash` with constant 32/64 is BLAKE2b-256/512; `crypto_box_easy` is X25519 and XSalsa20-Poly1305.
Category: sodium
Contract gap: 10.3 names `box`; this sample uses libsodium `crypto_box_easy`.
