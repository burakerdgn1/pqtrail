# 030-noble-key-schedule

Category: noble. KDF and MAC helpers that take a hash function as a value: `hkdf(sha256, ...)` is one HKDF occurrence, the bare reference `sha256` is not a call. One random call is a default parameter value; SHA3-256 is renamed on import.

Contract gap: `hkdf`, `hmac`, `pbkdf2Async`, `scrypt` and `randomBytes` of @noble/hashes are not listed in the CONVENTIONS table; names follow the node:crypto equivalents.
