# 001-require-crypto-md5

Tests `require('crypto')` (CommonJS) with `createHash('md5')` in a method chain.
The occurrence is the `createHash` call; the chained `update`/`digest` calls are not counted.
