# 021-random-bytes

Tests `randomBytes` and `randomFillSync` (CSPRNG, primitive drbg).
FP trap: `Math.random()` is not a cryptographic API and is not counted.
