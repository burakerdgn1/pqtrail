# 028-forge-device-provisioning

Category: node-forge. Device provisioning: callback and positional (`generateKeyPair(3072)`) RSA key generation, AES-GCM and 3DES-ECB ciphers, random bytes. PEM conversion and buffers are not counted.

Contract gap: the positional bit length and `forge.random.getBytesSync` are not in the CONVENTIONS table; the latter is forge's CSPRNG.
