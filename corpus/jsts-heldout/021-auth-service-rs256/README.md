# 021-auth-service-rs256

Category: jsonwebtoken. Named imports with options imported from a config file; sign options are spread and extended, and the accepted algorithms are an array that spreads an `as const` array.
`verify` gives one occurrence per listed algorithm.

Contract gap: object and array spread are not named in CONVENTIONS section 7; both operands are constant here.
