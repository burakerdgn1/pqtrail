# 036-jose-namespace-keypair-multiline

Tests `import * as jose`: `generateKeyPair('ES384')`, `generateKeyPair('EdDSA')` and a multi-line SignJWT chain.
The setProtectedHeader occurrence is reported on the line where the chain (`new jose.SignJWT`) starts, not the line of `.setProtectedHeader`.
