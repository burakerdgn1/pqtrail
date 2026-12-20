# 030-webcrypto-aes-cbc

Tests `webcrypto` destructured from `require('node:crypto')`: `importKey('raw', ..., 'AES-CBC')` and `encrypt({ name: 'AES-CBC', iv })`.
The raw key length is data-dependent, so both are `AES-CBC` without key size.
