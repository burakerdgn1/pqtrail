# migrate-app

Tiny JS application for the F6 acceptance demo. It uses only Node.js built-in
modules (`node:crypto`, `node:test`, `node:tls`). There is no `package.json` and
no registry install.

## What it does

- `hash.js`: `crypto.createHash('md5')` content digest. Playbook
  `md5-to-sha2-or-sha3` would replace this with SHA-256.
- `sign.js`: `crypto.sign` / `crypto.verify` with `RSA-SHA256`. Playbook
  `rsa-signature-to-mldsa-or-hybrid` would replace this RSA signature use.
- `tls-server.js`: local TLS 1.2 server on `127.0.0.1` (classical P-256 group).
  Playbook `tls12-to-tls13` would move the endpoint to TLS 1.3. Start it with
  `node tls-server.js` (default port 18443) or `node tls-server.js <port>`.
- `selfsigned.js`: builds a TEST-ONLY self-signed certificate in memory so the
  TLS helper does not need a committed key or certificate.

## Keys

RSA keypairs and the TLS certificate private key are generated at test time or
when the TLS helper starts. No private key is committed. Do not print or store
the generated private key values.

## Tests

```
node --test
```

The tests pass on the current MD5, RSA-SHA256, and TLS 1.2 code. After a
migration patch, update the digest fixtures and the signature / TLS expectations
so the tests still describe the new algorithms.

## Findings a scan should see

Source scan of this directory:

- MD5 from `createHash('md5')` in `hash.js` (`TR02102-1-MD5`).
- RSA-2048 key generation in `sign.js` and `tls-server.js`.
- RSA-SHA256 payload signatures from `crypto.sign` / `crypto.verify` in
  `sign.js`.
- RSASSA-PKCS1-SHA-256 from `createSign('RSA-SHA256')` in `selfsigned.js`
  (`TR02102-1-CLASSIC-SIG` when the asset is an RSA signature).
- TLS 1.2 from `tls.createServer` with `minVersion` and `maxVersion`
  `TLSv1.2` in `tls-server.js`.

Endpoint scan of the helper while it is listening on `127.0.0.1`:

- TLS 1.2 (`TR02102-2-TLS12`).
- Classical group (P-256), not a hybrid PQ group.
- Certificate signature RSA-SHA256.

This sample does not claim the current scanner resolves every one-shot
`sign('RSA-SHA256', ...)` call; the README lists the uses that are present in
the source.
