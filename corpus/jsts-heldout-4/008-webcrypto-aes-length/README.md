# 008-webcrypto-aes-length

WebCrypto AES-GCM: a 32-byte constant buffer makes `importKey` AES-256-GCM. The later `encrypt` uses a key returned by a project function, so 11.3 leaves the length unknown and the name stays family-level AES-GCM. A second `encrypt` takes the key as a parameter and is also AES-GCM.
Category: webcrypto
