# 048-tenant-jwt-options

Category: unresolved. Per-tenant settings. The default `RS256` can be overridden by a later spread of a parameter, so the sign call is UNRESOLVED.
The RSA key size is not constant: family-level `RSA`, resolved (CONVENTIONS section 5). `jwt.SignOptions` and `jwt.Algorithm` are type positions.

Contract gap: the promisified `generateKeyPair` is counted at its call, as in 004.
