# 002-node-prefix-sha1

Tests `require('node:crypto')` bound to a non-standard name (`nodeCrypto`) in a `.cjs` file.
The scanner must follow the binding, not the identifier spelling `crypto`.
