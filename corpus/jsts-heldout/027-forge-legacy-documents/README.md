# 027-forge-legacy-documents

Category: node-forge. Digest, PBKDF2 and HMAC helpers with sub-namespaces destructured from the module. `DIGESTS` is only used for a label and must not influence anything.

Contract gap: `pkcs5.pbkdf2` and `hmac` are not in the CONVENTIONS table. For HMAC the algorithm is an argument of `hmac.start('sha256', key)`, not of `hmac.create()`, so the occurrence is the `start` call ("the call that carries the algorithm").
