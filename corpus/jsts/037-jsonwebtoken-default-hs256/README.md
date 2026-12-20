# 037-jsonwebtoken-default-hs256

Tests jsonwebtoken: `sign` without `algorithm` defaults to HS256 (HMAC-SHA-256, resolved); `sign`/`verify` with RS256.
FP trap: `jwt.decode` performs no cryptography and is not counted.
