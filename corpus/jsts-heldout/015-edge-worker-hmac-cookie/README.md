# 015-edge-worker-hmac-cookie

Category: webcrypto. Edge worker that signs cookies. The algorithm object has a DOM type annotation; `sign` and `verify` name only `HMAC`, so they are family-level (the hash is in the key). `crypto.randomUUID` is not counted.
