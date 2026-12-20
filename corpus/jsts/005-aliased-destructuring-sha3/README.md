# 005-aliased-destructuring-sha3

Tests aliased destructuring (`const { createHash: makeDigest } = require('node:crypto')`) with `sha3-256`.
The callee is the alias `makeDigest`; the API is still `node:crypto.createHash`.
