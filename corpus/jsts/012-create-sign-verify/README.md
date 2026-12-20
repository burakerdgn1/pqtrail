# 012-create-sign-verify

Tests `createSign('RSA-SHA256')` / `createVerify('RSA-SHA256')` (RSASSA-PKCS1-SHA-256) and `createSign('SHA256')`, which is UNRESOLVED because the key type decides RSA vs. ECDSA.
FP trap: the instance methods `signer.sign` and `verifier.verify` are not occurrences.
