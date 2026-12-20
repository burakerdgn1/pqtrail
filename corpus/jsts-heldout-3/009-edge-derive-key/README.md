# 009-edge-derive-key

Edge unlock: `importKey(..., 'PBKDF2')` is not counted. `deriveKey` yields PBKDF2-HMAC-SHA-256 and AES-256-GCM. Decrypt uses the derived key of known length 256.
Category: webcrypto
Contract gap: decrypt key-size completion follows the derived `key` binding; 11.3 lists deriveKey length but not every binding path.
