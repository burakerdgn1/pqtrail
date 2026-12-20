# 006-enum-digest-algorithms

Category: node-crypto. Digest names are TypeScript string enum members imported from another file. `DigestAlgorithm.Sha512` is never used in a call.

Contract gap: enums are not listed in CONVENTIONS section 7. A string enum member has exactly one compile-time value, so resolved.
