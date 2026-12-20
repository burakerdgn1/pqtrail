# 020-isomorphic-crypto-shim

Category: webcrypto. Common shim for old Node versions: the global object, or the node:crypto export when it is missing. Both sides of `??` are the same WebCrypto API, so the calls are counted.

Contract gap: CONVENTIONS covers plain aliases of a crypto namespace only, not a fallback expression.
