# 035-jose-signjwt-jwtverify

Tests jose: `new SignJWT(...).setProtectedHeader({ alg: 'HS256' })` (HMAC-SHA-256) and `jwtVerify` with `algorithms: ['ES256', 'EdDSA']` (one occurrence per listed alg).
The setProtectedHeader call starts at `new` (start of the call expression).
