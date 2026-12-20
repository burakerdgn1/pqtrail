# 021-jose-issuer

jose asymmetric keys and signing; key loading is not counted.

Contract gap: `jose.importSPKI(pem, alg)` is not addressed by the contract list; it is treated as key loading and not counted.
