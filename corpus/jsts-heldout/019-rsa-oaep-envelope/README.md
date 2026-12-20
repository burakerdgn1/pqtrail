# 019-rsa-oaep-envelope

Category: webcrypto. Hybrid RSA-OAEP + AES-CBC envelope with the named `subtle` and `getRandomValues` exports of node:crypto and a spread algorithm object. `exportKey` is not counted.
The raw key import has no size argument, so it is family-level `AES-CBC`.
