# 059-fp-lookalike-modules

FP trap: identifiers named like library exports (`sha256`, `jwt.sign`) imported from local files, not from @noble/hashes or jsonwebtoken. Expected: no components.
