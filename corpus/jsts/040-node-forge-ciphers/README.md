# 040-node-forge-ciphers

Tests node-forge `cipher.createCipher('AES-CBC', key)` (AES-CBC, key size from data) and `'3DES-ECB'` (DES-EDE3-ECB).
FP trap: `cipher.start/update/finish` and `forge.util.createBuffer` are not counted.
