# 008-worker-aes-gcm

Worker AES-GCM: `generateKey` with length 256 is AES-256-GCM. `importKey` of unknown-length `plain` is family-level AES-GCM. Encrypt uses that imported key, so the name stays AES-GCM.
Category: webcrypto
