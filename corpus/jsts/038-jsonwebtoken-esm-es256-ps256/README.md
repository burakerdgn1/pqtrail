# 038-jsonwebtoken-esm-es256-ps256

Tests jsonwebtoken as an ESM default import: ES256 (ECDSA-P-256), PS256 (RSA-PSS-SHA-256), and `verify` without `algorithms`.
verify without `algorithms` accepts whatever the key allows, so it is UNRESOLVED (primitive unknown: could be MAC or signature).
