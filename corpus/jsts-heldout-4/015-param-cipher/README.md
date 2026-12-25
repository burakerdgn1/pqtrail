# 015-param-cipher

Cipher algorithm is a function parameter, so `createCipheriv` is UNRESOLVED even though the only caller passes a constant. A separate SHA-256 checksum is resolved.
Category: unresolved
