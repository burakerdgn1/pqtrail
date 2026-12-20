# JS/TS corpus conventions

This file is the contract a scanner author implements against for `corpus/jsts/`.
It refines `docs/plan/F1.md` S1/S2. Where S1 was silent or ambiguous, the decision made
here is marked **[decision]**. `tools/check-expected.mjs` enforces the mechanical parts
(positions, field names, enum values, and the name -> properties table in section 4).

## 1. Layout

- One example per folder `NNN-short-name/`: source files (`.js`, `.mjs`, `.cjs`, `.ts`),
  `expected.cbom.json`, and `README.md` (what is tested and why).
- The example folder is the scan root. `location` values are relative to it, `/`-separated
  (`index.js`, `main.mjs`).
- Sources are ASCII, LF line endings, 2-space indentation, no tabs. Columns are therefore
  the same whether counted in bytes, UTF-16 code units or code points.
- Libraries (`jose`, `jsonwebtoken`, `node-forge`, `@noble/*`, `bcrypt`) are not installed.
  They are recognised by module specifier only.

## 2. Positions (what is THE occurrence)

- `line`: 1-based line of the **start of the call expression**.
- `offset`: 1-based column of the start of the call expression. For a call this is the start
  of its callee expression: the `c` in `crypto.createHash('md5')`, the `c` in
  `crypto.subtle.digest(...)`, the `g` in `globalThis.crypto.subtle.sign(...)`, the `m` in
  `makeDigest(...)` (aliased import), the `s` in `subtle.importKey(...)`.
  With the TypeScript compiler API this is `callExpression.getStart()` (leading trivia
  excluded), converted to 1-based line/column.
- A leading `await`, `return`, `=`, `(` etc. is not part of the call: `await crypto.subtle.digest(...)`
  is reported at `crypto`.
- Method chains: the occurrence is the call that carries the algorithm, and its start is the
  start of the whole chain, because the chain is that call's callee.
  - `crypto.createHash('sha256').update(x).digest()` -> the `createHash` call, starting at `crypto`.
  - `new SignJWT(p).setProtectedHeader({ alg })` -> the `setProtectedHeader` call, starting at
    the `new` keyword. If the chain spans lines, `line` is the line of `new`
    (see `036-jose-namespace-keypair-multiline`, where `.setProtectedHeader` is on the next line).
- Arguments spread over several lines do not move the position (`014`, `025`, `031`, `032`).
- One call may yield several occurrences at the same position, one per algorithm:
  WebCrypto `deriveKey` (KDF/agreement + derived key type), `jwtVerify`/`jwt.verify` with
  `algorithms: [...]` (one per listed alg).
- Measurement (S2) matches on (location, line, name, primitive, resolution); `offset` is
  checked by `tools/check-expected.mjs` but is not part of the measurement key.
- `symbol` (informative, not measured): the callee source text, e.g. `crypto.createHash`,
  `makeDigest`, `subtle.deriveKey`. For a chained call it is `<chain head>().<method>`, e.g.
  `new SignJWT().setProtectedHeader`.
- `additionalContext` (not measured): the canonical API id, one of the component's
  `pqtrail:api` values (section 6), followed by ` pqtrail:context=test` if the call is in
  test code: a directory `test`, `tests`, `__tests__`, `__mocks__`, `e2e`, `fixtures`,
  `__fixtures__` or `examples`, or a file `*.test.*` / `*.spec.*`, relative to the scan root
  (`064`, `065`). The mark is never put on the component, where a merge could let it hide a
  production use.

## 3. Components

- One `cryptographic-asset` component per unique (name, cryptoProperties, resolution),
  as S1 says. All occurrences of it go in `evidence.occurrences`, sorted by
  (location, line, offset).
- **[decision]** S1 puts `pqtrail:api` on the component, but one component can be reached
  through several APIs (e.g. `createCipheriv` and `createDecipheriv` both give AES-128-GCM).
  The component then carries **one `pqtrail:api` property per distinct API, sorted**
  (CycloneDX allows repeated property names). Per-occurrence API is in `additionalContext`.
- Properties order: `pqtrail:resolution`, then `pqtrail:api` (sorted), then `pqtrail:keySize`
  (only for RSA-<bit> and DH-<bit>).
- `bom-ref` values in the corpus (`crypto:sha-256`, `crypto:unresolved-hash`,
  `crypto:rsa-2048-oaep`) are placeholders; WP3 `Normalize` rewrites them.
- **[decision]** A `file` component exists only for source files that contain at least one
  expected occurrence. Helper files with only constants (`046/config.mjs`) or fake modules
  (`058/crypto.js`) get no file component.
- **[decision]** FP-trap examples have `"components": []` (no file component either), as in
  ADR 0008 / `corpus/README.md`.
- `metadata.component` is `{ type: application, bom-ref: app:root, name: <folder name> }`.
  `metadata.tools` is omitted (optional per S2). `dependencies` is given
  (app:root -> files, file -> crypto refs) but optional.

## 4. Names and cryptoProperties

`cryptoProperties.assetType` is always `algorithm`. `algorithmProperties` contains exactly
the fields below; absent means the field is not emitted.

| name | primitive | algorithmFamily | parameterSetIdentifier | ellipticCurve | mode | padding | nistQSL |
|---|---|---|---|---|---|---|---|
| MD5 | hash | MD5 | | | | | |
| SHA-1 | hash | SHA-1 | | | | | |
| SHA-256 / SHA-384 / SHA-512 | hash | SHA-2 | 256 / 384 / 512 | | | | |
| SHA3-256 | hash | SHA-3 | 256 | | | | |
| HMAC-SHA-1, HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, HMAC | mac | HMAC | | | | | |
| AES-128-GCM / AES-256-GCM | ae | AES | 128 / 256 | | gcm | | |
| AES-GCM (key size unknown) | ae | AES | | | gcm | | |
| AES-256-CBC | block-cipher | AES | 256 | | cbc | | |
| AES-128-ECB | block-cipher | AES | 128 | | ecb | | |
| AES-CBC (key size unknown) | block-cipher | AES | | | cbc | | |
| AES-CTR (key size unknown) | block-cipher | AES | | | ctr | | |
| DES-EDE3-CBC / DES-EDE3-ECB | block-cipher | 3DES | | | cbc / ecb | | |
| RC4 | stream-cipher | RC4 | | | | | |
| ChaCha20-Poly1305 | ae | ChaCha20 | | | | | |
| RSA-2048 / RSA-4096 (key generation) | pke | | 2048 / 4096 | | | | 0 |
| RSA (key generation, size unknown) | pke | | | | | | 0 |
| RSA-2048 (WebCrypto RSA-OAEP generateKey) | pke | RSAES-OAEP | 2048 | | | oaep | 0 |
| RSA-OAEP (WebCrypto encrypt/decrypt) | pke | RSAES-OAEP | | | | oaep | 0 |
| RSASSA-PKCS1-SHA-256, RSASSA-PKCS1-SHA-1, RSASSA-PKCS1 | signature | RSASSA-PKCS1 | | | | pkcs1v15 | 0 |
| RSA-PSS-SHA-256, RSA-PSS (hash unknown) | signature | RSASSA-PSS | | | | | 0 |
| ECDSA-P-256 / ECDSA-P-384 / ECDSA-P-521 | signature | ECDSA | | nist/P-256 / nist/P-384 / nist/P-521 | | | 0 |
| ECDSA-secp256k1 | signature | ECDSA | | secg/secp256k1 | | | 0 |
| ECDSA (curve unknown) | signature | ECDSA | | | | | 0 |
| ECDH-P-256 / ECDH-P-384 | key-agree | ECDH | | nist/P-256 / nist/P-384 | | | 0 |
| ECDH (curve unknown) | key-agree | ECDH | | | | | 0 |
| Ed25519 | signature | EdDSA | | other/Ed25519 | | | 0 |
| X25519 | key-agree | ECDH | | other/Curve25519 | | | 0 |
| DH-2048 | key-agree | FFDH | 2048 | | | | 0 |
| PBKDF2-HMAC-SHA-256 / -SHA-512 | kdf | PBKDF2 | | | | | |
| HKDF-SHA-256 / HKDF-SHA-512 | kdf | HKDF | | | | | |
| scrypt | kdf | (not in enum: omitted) | | | | | |
| bcrypt | kdf | bcrypt | | | | | |
| CSPRNG | drbg | | | | | | |
| UNRESOLVED | from API (section 5), else unknown | | | | | | |

Only the names used by the corpus are enforced by the checker; the extra rows fix the
mapping for names a scanner may also emit.

Decisions behind the table:

- **[decision]** `parameterSetIdentifier` is set only where S1 shows it or the name carries a
  size: SHA-2/SHA-3 digest length, AES key bits, RSA/DH modulus bits. It is omitted for MD5,
  SHA-1, HMAC, 3DES, RC4, ChaCha20-Poly1305 and KDFs.
- **[decision]** There is no `RSA` value in the CycloneDX `algorithmFamiliesEnum`, so plain RSA
  key generation (`node:crypto`, node-forge) has no `algorithmFamily` and primitive `pke`
  (the key may be used for signing or encryption). WebCrypto `generateKey` fixes the scheme,
  so `RSA-OAEP` key generation is `RSA-2048` with family RSAES-OAEP / padding oaep
  (a different component from plain RSA-2048).
- **[decision]** `padding` is set only when the algorithm identifier states it: `oaep` for
  RSA-OAEP, `pkcs1v15` for RSASSA-PKCS1 names. AES-CBC/ECB padding (Node's default PKCS#7)
  is not emitted.
- **[decision]** X25519 uses family `ECDH` with curve `other/Curve25519`.
- **[decision]** bcrypt and scrypt are primitive `kdf` (password hashing = key stretching),
  like PBKDF2.
- **[decision] Family-level names.** When the call itself does not contain a parameter the
  canonical name needs (key size, curve, hash), that segment is dropped instead of guessed,
  and the result is still `resolved`: `AES-GCM`, `AES-CBC`, `ECDSA`, `ECDH`, `HMAC`,
  `RSASSA-PKCS1`, `RSA-OAEP`. This mirrors S1 "bit bilinmiyorsa bitsiz". The key that carries
  the missing parameter is not tracked. (For symmetric key lengths this last sentence is
  replaced by section 11.3.)
- `nistQuantumSecurityLevel` is 0 for every classical asymmetric name (also the family-level
  ones), absent for hash/MAC/cipher/KDF/DRBG and for UNRESOLVED.
- Algorithm strings are matched case-insensitively and normalised: `sha256`, `SHA256`,
  `SHA-256`, `sha-256` -> SHA-256; `sha1` -> SHA-1; `sha3-256` -> SHA3-256;
  curve aliases `prime256v1` = `P-256` = `secp256r1` -> P-256, `secp384r1` = `P-384` -> P-384.

## 5. What is counted, per API

`N` = node:crypto (`require('crypto')`, `require('node:crypto')`, `import ... from 'crypto'`
or `'node:crypto'`, as default, namespace, named, or aliased destructuring import).

| API (callee) | Occurrence | Name source | primitive if UNRESOLVED |
|---|---|---|---|
| N `createHash(alg)`, N `hash(alg, data)` | yes | alg | hash |
| N `createHmac(alg, key)` | yes | `HMAC-` + alg | mac |
| N `createCipheriv(alg, ...)`, `createDecipheriv` | yes | cipher name, `aes-<bits>-<mode>` -> `AES-<bits>-<MODE>`, `des-ede3-cbc` -> DES-EDE3-CBC, `rc4`, `chacha20-poly1305` | unknown |
| N `createSign(alg)`, `createVerify(alg)` | yes | `RSA-SHA256` / `sha256WithRSAEncryption` -> RSASSA-PKCS1-SHA-256, `RSA-SHA1` -> RSASSA-PKCS1-SHA-1. A bare digest (`'SHA256'`) does not fix RSA vs. ECDSA -> UNRESOLVED | signature |
| N `sign(alg, data, key)`, `verify(...)` (one-shot) | yes | **[decision]** the scheme comes from the key object. With `alg` null/undefined it is resolved only if the key comes from `generateKeyPair(Sync)`, or from `createPrivateKey`/`createPublicKey` over such a key or a constant JWK, bound in the same function as the call (`066`, `067`); otherwise UNRESOLVED (`013`, `068`) | signature |
| N `generateKeyPair(type, opts)`, `generateKeyPairSync` | yes | `rsa` + `modulusLength` -> RSA-<bits>; `ec` + `namedCurve` -> **[decision]** ECDSA-<curve> (`secp256k1` -> ECDSA-secp256k1); `ed25519` -> Ed25519; `x25519` -> X25519. `rsa` with absent/non-constant modulusLength -> family-level `RSA` (resolved, no size, no keySize); non-constant type -> UNRESOLVED | unknown |
| N `pbkdf2(pw, salt, iter, len, digest, cb)`, `pbkdf2Sync` | yes | `PBKDF2-HMAC-` + digest (5th argument) | kdf |
| N `scrypt`, `scryptSync` | yes | scrypt | n/a |
| N `hkdf(digest, ...)`, `hkdfSync` | yes | `HKDF-` + digest (1st argument) | kdf |
| N `randomBytes`, `randomFill`, `randomFillSync`; `crypto.getRandomValues` | yes | CSPRNG | n/a |
| N `createDiffieHellman(bits)` | yes | DH-<bits> (prime given as buffer -> UNRESOLVED) | key-agree |
| N `createECDH(curve)` | yes | ECDH-<curve> | key-agree |
| WebCrypto `subtle.digest(alg, data)` | yes | alg (string or `{ name }`) | hash |
| `subtle.generateKey(alg, ...)` | yes | ECDSA/ECDH + namedCurve -> ECDSA-/ECDH-<curve>; AES-* + length -> AES-<len>-<MODE>; HMAC + hash -> HMAC-<hash>; RSA-* + modulusLength -> RSA-<bits>; Ed25519 / X25519 | unknown |
| `subtle.importKey(fmt, data, alg, ...)` | yes, except KDF base keys | same as generateKey but sizes usually absent (family-level name). **[decision]** `importKey(..., 'PBKDF2' / 'HKDF', ...)` is NOT counted; the `deriveKey`/`deriveBits` call is | unknown |
| `subtle.sign/verify(alg, key, data)` | yes | `Ed25519`; `ECDSA` (curve in key); `HMAC` (hash in key); `RSASSA-PKCS1-v1_5` -> RSASSA-PKCS1; `RSA-PSS` -> RSA-PSS (family-level) | unknown |
| `subtle.encrypt/decrypt(alg, key, data)` | yes | `AES-GCM`, `AES-CBC`, `AES-CTR` (family-level); `RSA-OAEP` | unknown |
| `subtle.deriveKey(alg, base, derivedAlg, ...)` | yes, **two occurrences** at the same position | (1) PBKDF2 + hash -> PBKDF2-HMAC-<hash>; HKDF + hash -> HKDF-<hash>; ECDH -> ECDH (curve in key); (2) the derived key type, named as in generateKey | unknown |
| `subtle.deriveBits(alg, ...)` | yes | as (1) of deriveKey | unknown |
| jose `new SignJWT(p).setProtectedHeader({ alg })` | yes (the setProtectedHeader call) | JWS alg (below) | unknown |
| jose `jwtVerify(t, k, { algorithms })` | yes, one per alg | JWS alg; without `algorithms` -> one UNRESOLVED | unknown |
| jose `generateKeyPair(alg)` | yes | JWS alg (`EdDSA` -> Ed25519, jose's default crv) | unknown |
| jsonwebtoken `sign(p, k, opts)` | yes | `opts.algorithm`; **no algorithm option -> HS256 -> HMAC-SHA-256, resolved** (documented library default) | unknown |
| jsonwebtoken `verify(t, k, { algorithms })` | yes, one per alg | JWS alg; without `algorithms` -> one UNRESOLVED (accepted alg depends on the key) | unknown |
| node-forge `md.<alg>.create()` | yes | `sha1` -> SHA-1, `md5` -> MD5, `sha256` -> SHA-256 ... | n/a |
| node-forge `pki.rsa.generateKeyPair({ bits })` | yes | RSA-<bits> | unknown |
| node-forge `cipher.createCipher(alg, key)`, `createDecipher` | yes | `AES-CBC` -> AES-CBC (size from key), `3DES-ECB` -> DES-EDE3-ECB, `3DES-CBC` -> DES-EDE3-CBC | unknown |
| @noble/curves `<curve>.sign`, `.verify`, `.getSharedSecret`, `.keygen` | yes | `ed25519` -> Ed25519, `secp256k1` -> ECDSA-secp256k1, `p256` -> ECDSA-P-256 (getSharedSecret: ECDH-<curve>, `x25519` -> X25519) | n/a |
| @noble/hashes `sha256(..)`, `sha512`, `sha1`, `sha3_256`, also `<fn>.create()` | yes | the imported function | n/a |
| bcrypt / bcryptjs `hash`, `hashSync`, `compare`, `compareSync` | yes | bcrypt | n/a |

JWS `alg` mapping (jose, jsonwebtoken): `HS256/384/512` -> HMAC-SHA-256/384/512,
`RS256` -> RSASSA-PKCS1-SHA-256, `PS256` -> RSA-PSS-SHA-256, `ES256` -> ECDSA-P-256,
`ES384` -> ECDSA-P-384, `ES512` -> ECDSA-P-521, `ES256K` -> ECDSA-secp256k1, `EdDSA` -> Ed25519.

Library recognition is by module specifier: `jose`, `jsonwebtoken`, `node-forge`,
`@noble/curves` and any `@noble/curves/<sub>`, `@noble/hashes/<sub>`, `bcrypt`, `bcryptjs`.
The binding must come from that import/require; identifiers with the same spelling from
other modules are not counted (`059`).

### Not counted

- Instance methods on objects returned by crypto factories: `hash.update/digest`,
  `cipher.update/final/getAuthTag/setAuthTag/setAutoPadding`, `signer.sign`,
  `verifier.verify`, `ecdh.generateKeys/computeSecret`, `dh.generateKeys`, forge
  `cipher.start/update/finish`, `KeyObject.export`.
- Key loading without an algorithm: N `createPublicKey`, `createPrivateKey`,
  `createSecretKey`; `subtle.exportKey`.
- Introspection and helpers: `getHashes`, `getCiphers`, `getCurves`, `timingSafeEqual`,
  `constants`, `randomUUID`, `randomInt`, `bcrypt.genSalt`, `jwt.decode`,
  `ed25519.getPublicKey`, `Math.random`.
- Anything in comments, string literals and template text; type-only imports and type
  positions in TypeScript.
- Calls on a `crypto` identifier that is bound to something other than node:crypto /
  the global WebCrypto object (local module, local object, shadowing parameter) (`058`).

## 6. API ids (`pqtrail:api`, `additionalContext`)

`node:crypto.<export>` (canonical export name even when imported under an alias, e.g.
`makeDigest` -> `node:crypto.createHash`), `webcrypto.subtle.<method>`,
`webcrypto.getRandomValues`, `jose.SignJWT.setProtectedHeader`, `jose.jwtVerify`,
`jose.generateKeyPair`, `jsonwebtoken.sign`, `jsonwebtoken.verify`,
`node-forge.md.<alg>.create`, `node-forge.pki.rsa.generateKeyPair`,
`node-forge.cipher.createCipher`, `@noble/curves.<curve>.<method>`,
`@noble/hashes.<fn>`, `bcrypt.hash`, `bcrypt.compare`.
`crypto.subtle` reached through the global `crypto`, `globalThis.crypto`,
`require('crypto').webcrypto` or node:crypto's `subtle`/`webcrypto` exports is always
`webcrypto.*`.

## 7. Resolution (constant evaluation)

An argument is **resolved** only if it evaluates to a single constant using
intra-file / intra-example constant propagation:

- string/number literals, `+` concatenation and template literals of constants
  (`'sha' + '256'`, `` `aes-${BITS}-${MODE}` ``) (`047`);
- a `const` binding, or a `let`/`var` binding initialised with a constant and never
  reassigned anywhere in its scope (`044`, `045`);
- a property of a module-level `const` object literal (`ALGS.hash`, `ALGS['hmac']`),
  with or without TypeScript `as const`, when the property is never assigned (`048`, `053`);
- TypeScript type annotations (`const STRONG: string = 'sha512'`) and `as const` do not
  change the value (`053`);
- a `const` exported from another file of the same example and imported by a relative
  specifier (`046`);
- a `const` alias of a crypto namespace (`const subtle = globalThis.crypto.subtle`,
  `const { subtle } = require('crypto').webcrypto`) is followed for the callee (`031`, `034`).

Everything else is **UNRESOLVED** (`name: "UNRESOLVED"`, primitive from the table in
section 5, `pqtrail:resolution: unresolved`), never guessed:

- **[decision]** function parameters, even when the only caller passes a constant
  (interprocedural flow is out of scope) (`049`, `054`);
- `process.env.*` (also with a `|| 'literal'` fallback), request/user input, any
  non-constant expression (`050`);
- **[decision]** a conditional (`a ? 'sha1' : 'sha256'`), directly or through a const:
  UNRESOLVED, not two occurrences (`051`);
- a binding that is reassigned (`052`);
- APIs whose scheme depends on the key object: one-shot `sign`/`verify` (except the
  same-function case of section 5),
  `createSign('SHA256')`, `jwt.verify` / `jwtVerify` without `algorithms` (`012`, `013`, `038`).

Unresolved occurrences of different APIs with the same primitive share one component
(e.g. UNRESOLVED/hash from `createHash` and `subtle.digest`), carrying both `pqtrail:api`
values.

## 8. FP-trap examples

Examples whose whole point is that nothing (or less) is reported: `055`-`062` expect no
components, `063` expects only the real call. In-example traps (calls that must not be
counted) also appear in `012`, `021`, `037`, `040`, `041`, `043`.

## 9. Checker

`node corpus/jsts/tools/check-expected.mjs` validates every example: JSON parses,
`specVersion` 1.7, only CycloneDX 1.7 field names, enum values read from
`internal/cbom/schema/`, names/properties match section 4, every occurrence line exists, the
position is code (not comment/string), sits at the start of an expression and starts with
the recorded callee followed by `(`, occurrences are sorted, `pqtrail:api` matches the
occurrences, file components match occurrence locations, README and source size limits.

## 10. Extensions (F2-7)

This section adds to sections 2-7; it changes no name and no rule above. Where a case is
named both here and above, this text only says how the rule above applies to it.

### 10.1 Positions

- `new X(...)` is an occurrence when the constructor call names the algorithm (elliptic,
  node-rsa, aes-js, jssha, jsrsasign). `line`/`offset` is the `new` keyword, `symbol` is
  `new <class>`, e.g. `new EC`. Methods of such an object are instance methods (section 5).
- A JWE header names two algorithms, `alg` and `enc`: two occurrences of one call. `alg: 'dir'`
  is no algorithm and gives none.

### 10.2 More names

Same patterns as section 4. "family" is `algorithmFamily`; `-` means the field is omitted
because the CycloneDX enum has no value.

| name | primitive | family | other fields |
|---|---|---|---|
| ML-KEM-512 / -768 / -1024 | kem | ML-KEM | parameterSetIdentifier 512/768/1024, nistQSL 1/3/5 |
| ML-DSA-44 / -65 / -87 | signature | ML-DSA | parameterSetIdentifier 44/65/87, nistQSL 2/3/5 |
| SLH-DSA-SHA2-128s ... SLH-DSA-SHAKE-256f | signature | SLH-DSA | parameterSetIdentifier `SHA2-128s`, nistQSL 1/3/5 |
| RSAES-PKCS1 | pke | RSAES-PKCS1 | padding pkcs1v15, nistQSL 0 |
| Argon2id / Argon2i / Argon2d; Argon2 (variant not stated) | kdf | - | |
| EVP_BytesToKey | kdf | - | |
| PBKDF2 (hash not stated) | kdf | PBKDF2 | |
| XChaCha20-Poly1305 | ae | ChaCha20 | |
| XSalsa20-Poly1305 | ae | Salsa20 | |
| ChaCha20, XChaCha20 / Salsa20, XSalsa20 / Rabbit | stream-cipher | ChaCha20 / Salsa20 / RABBIT | |
| AES-GCM-SIV, AES-SIV (with bits if stated) | ae | AES | mode other |
| AES-KW, AES-KWP | key-wrap | AES | mode other |
| AES-256 (key without a mode) | block-cipher | AES | parameterSetIdentifier 256 |
| CAMELLIA-256-CBC, ARIA-128-GCM, SEED-CBC, IDEA-CBC, CAST5-CBC, Blowfish-CBC, RC2-CBC, DES-CBC, SM4-CBC | block-cipher (`ae` for GCM/CCM) | as named, SM4 - | mode, parameterSetIdentifier if stated |
| BLAKE2b-512, BLAKE2b-256, BLAKE2s-256, BLAKE2b (length not stated) | hash | BLAKE2 | |
| BLAKE3, Whirlpool, MD2 | hash | as named | |
| Keccak-256 (and -224/-384/-512), SM3 | hash | - | Keccak before standardisation is not SHA-3 |
| HMAC-SHA-512-256 (libsodium `crypto_auth`, truncated) | mac | HMAC | |
| Poly1305, SipHash-2-4, KMAC128/256 | mac | Poly1305, SipHash, KMAC | |
| Schnorr-secp256k1 | signature | - | ellipticCurve secg/secp256k1, nistQSL 0 |
| BLS12-381 | signature | BLS | nistQSL 0 |
| ECDSA-/ECDH-brainpoolP256r1 ... and other SEC 2 curves | as ECDSA / ECDH | | ellipticCurve brainpool/... or secg/... |

OpenSSL digest aliases name the digest: `createHash('RSA-SHA256')` -> SHA-256.

### 10.3 More APIs

| API | Occurrence and name |
|---|---|
| N `publicEncrypt`, `privateDecrypt` | `padding` next to the key: `RSA_PKCS1_OAEP_PADDING` -> RSA-OAEP, `RSA_PKCS1_PADDING` -> RSAES-PKCS1. Without `padding` -> RSA-OAEP (documented default), but only if the argument is an object without `padding` or certainly a key (text, Buffer, KeyObject by value, origin or type). Otherwise UNRESOLVED, primitive pke |
| N `privateEncrypt`, `publicDecrypt` | RSA (family level: type 1 padding without a digest) |
| N `diffieHellman({ privateKey, publicKey })`, `encapsulate`, `decapsulate` | from the key, under the same-function rule of one-shot `sign`; else UNRESOLVED, key-agree / kem |
| N `argon2`, `argon2Sync` | first argument |
| N `generateKeyPair` with a post-quantum type | `ml-kem-768` -> ML-KEM-768 and so on |
| `crypto-browserify`, `react-native-quick-crypto`, `react-native-crypto` | like N; the API id starts with the package name |
| `subtle.encapsulateKey/Bits`, `decapsulateKey/Bits` | the KEM, for `...Key` also the shared key type |
| `subtle.deriveKey(..., 'HKDF' / 'PBKDF2', ...)` | the derived KDF base key is not counted (as for importKey) |
| jose `EncryptJWT` / `CompactEncrypt` / `FlattenedEncrypt` `.setProtectedHeader` | `alg` (RSA-OAEP*, RSA1_5 -> RSAES-PKCS1, ECDH-ES* -> ECDH, A*KW, PBES2-HS* -> PBKDF2-HMAC-*) and `enc` |
| jose `jwtDecrypt`, `compactDecrypt`, `flattenedDecrypt`, `generalDecrypt` | one per `keyManagementAlgorithms` and `contentEncryptionAlgorithms` entry; without both one UNRESOLVED |
| jose `generateKeyPair('EdDSA' / 'ECDH-ES', { crv })` | `crv` selects Ed25519 / Ed448 / X25519 / ECDH-<curve>; an unknown `crv` is not the default |
| jsonwebtoken `sign(p, k, { header: { alg } })` | `header.alg` (merged over the generated header) |
| node-forge `hmac.create().start(md, key)` | HMAC-<md>, counted at `start`; `start(null, ...)` is not counted |
| node-forge `pkcs5.pbkdf2(p, s, n, len, md)` | PBKDF2-HMAC-<md>, default SHA-1 |
| node-forge `random.getBytes(Sync)`; `ed25519.*` | CSPRNG; Ed25519 |
| node-forge RSA key `.encrypt/.decrypt(data, scheme)`, `.sign(md, scheme)`, `.verify` | default RSAES-PKCS1 / RSASSA-PKCS1; API id `node-forge.rsa.<method>`. These calls name an algorithm of their own, so they are not covered by "instance methods" of section 5 |
| @noble/hashes `hmac`, `hkdf`, `pbkdf2(Async)`, `scrypt(Async)`, `argon2*`, `randomBytes` | hash from the function given as argument |
| @noble/ciphers `gcm(key, nonce)` etc. | the factory call; AES without key size |
| @noble/post-quantum `<set>.keygen/sign/verify/encapsulate/decapsulate` | the parameter set |
| @noble/secp256k1, @noble/ed25519, secp256k1 | sign / verify / shared secret |
| crypto-js | hashes, `Hmac*`, `PBKDF2` (without `hasher` -> PBKDF2, the default changed between releases), `EvpKDF`, `<cipher>.encrypt/decrypt` (documented default mode CBC), `algo.*.create`, `lib.WordArray.random`; `SHA3` is Keccak-<outputLength, default 512> |
| tweetnacl, libsodium-wrappers(-sumo), sodium-native | fixed algorithms; `box` gives X25519 and XSalsa20-Poly1305; `nacl.auth` is HMAC-SHA-512-256; `nacl.scalarMult` and `nacl.scalarMult.base` are X25519; `crypto_generichash` is BLAKE2b-256/512 when the wrappers length or the sodium-native output buffer length is the constant 32/64 |
| elliptic `new ec(curve)`, `new eddsa('ed25519')` | ECDSA-<curve> (as N `generateKeyPair('ec')`), Ed25519 |
| argon2, @node-rs/argon2 | `hash`: `type` / `algorithm`, default Argon2id; `verify`: Argon2 |
| bcrypt-nodejs, @node-rs/bcrypt | like bcrypt |
| node-rsa `new NodeRSA({ b })` | RSA-<b>; loading a key is not counted |
| md5, sha1, sha256, blueimp-md5, js-md5, js-sha1, js-sha256, js-sha512, js-sha3, crypto-hash, fast-sha256, hash.js, sha.js, create-hash, create-hmac, hasha, hash-wasm, pbkdf2, scrypt-js, randombytes, aes-js, jssha, jsrsasign, ethereum-cryptography, expo-crypto | the function or algorithm argument |
| express-jwt, koa-jwt, passport-jwt `new Strategy`, fast-jwt, jwt-simple, hono/jwt | JWS alg; a verifier without algorithms -> UNRESOLVED |
| @peculiar/webcrypto, isomorphic-webcrypto, uncrypto | `webcrypto.*` |

API ids are `<package>.<export path>`; for a package that is itself the function, `<package>`.

### 10.4 Resolution: constants

Still one rule: an argument is resolved only if it can have a single value. In addition to
the list in section 7 this covers

- CommonJS constants: `module.exports = {...}`, `exports.X = ...` written once at the top level;
  ES `export default`, `export *`, `export { a as b }`, `import * as ns`, `import x = require()`;
- enum members, `namespace` constants, getters that only return a constant, class fields
  (`static`, `readonly`, `#private`, or never written), fields set once, unconditionally, in the
  constructor. A field that a subclass overrides or that is written elsewhere is unknown;
- object spread, `Object.freeze`, `Object.assign`, array spread, destructuring (nested, with
  defaults, with rest), `Map` and array lookups with a constant key;
- arithmetic and pure string / array methods on constants (`toLowerCase`, `join`, `replace`, ...);
- `a || b`, `a ?? b` when the left operand is itself constant.

Function parameters (also with a default value), return values of functions, conditionals,
reassigned bindings, environment variables and npm packages stay UNRESOLVED.

### 10.5 Resolution: objects that may change

An options object or key pair is followed from the place where it is created through
bindings, aliases, containers, class fields, exports and parameters of project functions.
The line is:

- **Unknown:** a property that is written anywhere through one of these names (other
  properties keep their value); every property once the object is handed to code outside the
  project (`enrich(opts)`, `new Client(opts)`, `list.push(opts)`), because it may write to it.
  A missing option is then unknown too: no library default is assumed.
- **Still constant:** reading, copying (`{ ...opts }`), returning or exporting the object;
  passing it to a tracked crypto library, to `console`, `JSON`, `Object`, `Array`, to a logging
  method (`log`, `trace`, `debug`, `info`, `warn`, `error`) that the project does not define
  itself, or to a project function that does
  not write to it; handing it on only after the analyzed call, in the same function and not in
  a common loop.

### 10.6 Spread arguments

A spread of a constant array is expanded. From an unknown spread on, every argument position is
unknown: neither read from a later argument nor treated as missing.

### 10.7 Reaching an API

The callee is followed through project modules that re-export or carry it, object members,
class fields, `util.promisify(fn)` (also pify, es6-promisify, bluebird), `.bind(x)`, `.call`,
`.apply`, `createRequire`, `process.getBuiltinModule`, interop helpers of compiled code
(`__importDefault(require('crypto'))`, `(0, crypto_1.createHash)(...)`), `import(...).then`,
and through `a ?? b`, `a || b`, `c ? a : b` when both sides are the same API. A variable without
an initial value that is assigned a tracked module exactly once (`try { crypto = require(...) }`)
holds that module.

### 10.8 Skipped files

A file that is nested too deeply to be analyzed is not scanned: it appears in
`pqtrail:skipped.path`, is counted in `pqtrail:skipped.tooComplex` (present only when not zero)
and not in `pqtrail:filesScanned`. The command line names it with the reason.

## 11. Ekler (F2-8)

Bu bölüm üç konu ekler: koddaki TLS yapılandırması, yardımcı fonksiyon/factory üzerinden gelen
kütüphaneler ve anahtar uzunluğuyla ad tamamlama. Yukarıdaki bölümlerle çelişirse bu bölüm
geçerlidir.

### 11.1 TLS yapılandırması

**API'ler ve konum**

| API | `pqtrail:api` |
|---|---|
| `tls.createServer(options, ...)` | `node:tls.createServer` |
| `tls.connect(options)`, `connect(port, options)`, `connect(port, host, options)` | `node:tls.connect` |
| `tls.createSecureContext(options)` | `node:tls.createSecureContext` |
| `https.createServer(options, ...)` | `node:https.createServer` |
| `http2.createSecureServer(options, ...)` | `node:http2.createSecureServer` |

- **[karar]** Occurrence, TLS API **çağrısıdır** (satır, sütun, `symbol` = callee). Seçenek nesnesi
  değişkende, başka dosyada ya da yayılımla gelse de değerlerin yazıldığı satır konum değildir
  (`092`). Aynı seçenekleri alan iki çağrı iki occurrence verir. Bir çağrıda aynı varlık bir kez
  sayılır. `createSecureContext` sonucunu `secureContext` olarak alan çağrı bir şey eklemez.
- `http.createServer`, `http2.createServer` (şifresiz) ve `net.connect` TLS API'si değildir.
  `https.request` / `get` / `Agent`, `http2.connect` ve `secureProtocol` bu sürümde kapsam dışıdır
  (korpusta ne beklenir ne tuzak olarak kullanılır).
- Import biçimi ve `node:` öneki bölüm 5 / 10.7 ile aynıdır. Aynı adlı yerel nesne sayılmaz (`096`).

**Varlıklar** (`evidence`, `pqtrail:resolution`, `pqtrail:api` algoritmalardaki gibi)

| varlık | `name` | `cryptoProperties` |
|---|---|---|
| sürüm | `TLS 1.0` ... `TLS 1.3` | `assetType: protocol`, `protocolProperties: { type: tls, version }` |
| şifre takımları | `TLS` | `assetType: protocol`, `protocolProperties: { type: tls, cipherSuites: [{ name }] }`, `version` yok |
| çözülemeyen sürüm / liste | `UNRESOLVED` | `assetType: protocol`, `protocolProperties: { type: tls }` |

- **[karar]** Sürümler ve takımlar ayrı varlıklardır: `ciphers` metni hangi sürüme ait olduğunu
  söylemez. Takımlar `name`'e göre sıralı ve tekildir; aynı liste aynı varlığı paylaşır.
  `identifiers` isteğe bağlıdır ve ölçülmez; `algorithms` yazılmaz.
- **[karar]** Takımdan türetilen algoritmalar (AES-128-GCM, SHA-256, ...) ayrı bileşen olarak
  **üretilmez**; takım adı `cipherSuites` içindedir.
- Ölçüm demeti (`internal/measure/items.go` ile aynı): protokol varlığında
  (location, line, `tls <version>` ya da `tls`, boş primitive, resolution); ayrıca her takım için
  (location, line, takım adı, primitive = sürüm, burada boş, resolution).

**`minVersion` / `maxVersion`**

- `'TLSv1'`, `'TLSv1.1'`, `'TLSv1.2'`, `'TLSv1.3'` -> 1.0, 1.1, 1.2, 1.3.
- İki sınır da varsa aralıktaki **her** sürüm bir varlıktır. **[karar]** Yalnız biri varsa yalnız o
  sürüm: öteki uç çalışma zamanı varsayılanıdır, kod söylemez. İkisi de yoksa sürüm varlığı yok.
- Sabit olmayan değer (ya da listede olmayan metin) -> `UNRESOLVED` protokol; diğer sınır sabitse
  onun sürümü yine raporlanır, aralık doldurulmaz (`095`).

**`ciphers`** (OpenSSL listesi)

- `:`, `,` ya da boşlukla bölünür. `!`, `-`, `+` ile başlayan ve `@` yönergesi olan parçalar atlanır.
- Tek bir takımı adlandıran parça (IANA adı `TLS_...` ya da OpenSSL adı) IANA adıyla yazılır:
  `ECDHE-RSA-AES128-GCM-SHA256` -> `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
  `ECDHE-ECDSA-AES256-GCM-SHA384` -> `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`,
  `AES128-SHA` -> `TLS_RSA_WITH_AES_128_CBC_SHA`, `RC4-SHA` -> `TLS_RSA_WITH_RC4_128_SHA`,
  `DES-CBC3-SHA` -> `TLS_RSA_WITH_3DES_EDE_CBC_SHA`.
- **[karar]** Grup sözcükleri (`HIGH`, `DEFAULT`, `ALL`, `ECDHE`, `AESGCM`, `RC4`, `aNULL`, ...)
  takım değildir: açılmaz, yazılmaz. Hiç takım kalmazsa `TLS` varlığı yoktur.
- Sabit olmayan değer (`process.env.X || '...'` dahil) -> `UNRESOLVED` protokol.
- Bir çağrıda sürüm ve liste birlikte çözülemiyorsa tek `UNRESOLVED` protokol occurrence'ı olur.

**`ecdhCurve`** (`:` ile bölünür; her parça bir `algorithm` varlığı)

- `prime256v1` = `secp256r1` = `P-256` -> ECDH-P-256; `secp384r1` = `P-384` -> ECDH-P-384;
  `secp521r1` = `P-521` -> ECDH-P-521; `X25519` -> X25519; `X448` -> X448 (ECDH, `other/Curve448`);
  diğer eğriler `ECDH-<eğri>`. `X25519MLKEM768` -> `X25519MLKEM768` (`kem`, ML-KEM, 768,
  `other/Curve25519`, düzey 3); diğer melez gruplar aynı kalıpla.
- `auto` bir grup adlandırmaz: varlık yok. Sabit olmayan değer -> `UNRESOLVED`, `key-agree`.

**`sigalgs`** (`:` ile bölünür; her parça bir `signature` varlığı)

| parça | ad |
|---|---|
| `RSA+SHAn`, `rsa_pkcs1_shaN` | RSASSA-PKCS1-SHA-n |
| `RSA-PSS+SHAn`, `rsa_pss_rsae_shaN`, `rsa_pss_pss_shaN` | RSA-PSS-SHA-n |
| `ECDSA+SHAn` (eğri yazmaz) | ECDSA |
| `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` | ECDSA-P-256 / -P-384 / -P-521 |
| `ed25519`, `ed448` | Ed25519, Ed448 |

Sabit olmayan değer -> `UNRESOLVED`, `signature`.

**`secureOptions`**

- **[karar]** Kendi başına bulgu değildir. `SSL_OP_NO_TLSv1`, `_1`, `_2`, `_3` bayrakları yalnızca
  `minVersion`/`maxVersion`'dan gelen sürüm kümesinden o sürümü çıkarır (`094`). Sürüm yazılmamışsa
  hiçbir şey eklemez. Bayraklar `|` ile birleşir; kaynağı `crypto.constants` ya da `constants`'tır.
  Diğer bayraklar ve çözülemeyen değer yok sayılır (`UNRESOLVED` üretmez).

**Seçenek nesnesi**

- Nesne, bölüm 10.4 / 10.5 kurallarıyla izlenir: değişken, başka dosya, yayılım, `Object.assign`.
  Yayılımda son yazan kazanır.
- **[karar]** `UNRESOLVED` yalnız anahtar görünür bir nesne literalinde yazılmışsa ama değeri kesin
  değilse üretilir. Görünmeyen nesne (dışarıdan gelen parametre) ya da içeriği bilinmeyen yayılım
  tek başına bulgu üretmez. Bilinmeyen yayılım yazılmış bir anahtardan **sonra** geliyorsa onu
  ezebilir -> o ayar `UNRESOLVED`; **önce** geliyorsa etkisizdir (`093`).
- TLS ayarı yazmayan çağrı (`{ host, port }`, `{ key, cert }`) bulgu üretmez: varsayılan uydurulmaz.

### 11.2 Yardımcı fonksiyon ve factory üzerinden kütüphane

Kütüphane **bağlaması** (modülün kendisi, default/named export'u ya da alt nesnesi) şu yollardan
izlenir; occurrence yine kütüphane üzerindeki çağrıdır (factory satırı değil) ve `pqtrail:api`
gerçek paketin kimliğidir:

- proje modülünün yeniden dışa aktarması: `module.exports = require('node-forge')`,
  `export default forge`, `export { CryptoJS as cjs }` (`098`, `099`);
- proje fonksiyonunun (`async` dahil, `await` ile alınan) dönüş değeri: `return forge`,
  `await _sodium.ready; return _sodium`, ya da fonksiyonlar zinciri (`097`, `099`);
- tam bir kez atanan önbellek değişkeni (`if (!cached) { cached = sodium } return cached`) ve
  kütüphaneyi taşıyan nesne döndürmek (`return { hashing: CryptoJS }`) (`100`).

Sınırlar:

- **[karar]** Bütün `return` yolları **aynı** bağlamayı vermelidir. Kütüphane ya da başka bir nesne
  döndüren, parametresini döndüren ya da sahte/taklit nesne döndüren fonksiyon izlenmez ve bulgu
  üretmez (`101`).
- Bu yalnız kütüphane bağlaması içindir. Fonksiyon dönüşleri **sabit değer** (algoritma adı, anahtar
  uzunluğu) olarak hâlâ izlenmez (10.4) ve algoritma parametresini geçiren sarmalayıcılar
  `UNRESOLVED` kalır.

### 11.3 Anahtar uzunluğuyla ad

Ad anahtar uzunluğu taşıyorsa (AES, Camellia, ARIA) ve uzunluk koddan kesin biliniyorsa tam ad
yazılır (`AES-256-CBC`, `parameterSetIdentifier: "256"`). Aksi halde aile adı (`AES-CBC`) yazılır ve
sonuç yine `resolved` olur. Kipi ve primitive değerini değiştirmez. RSA, ECDSA, ECDH, HMAC adlarına
dokunmaz. Kapsam: WebCrypto `encrypt`/`decrypt`/`importKey`, node-forge `createCipher`/
`createDecipher`, crypto-js `<cipher>.encrypt/decrypt`, `@noble/ciphers`. `node:crypto`
`createCipheriv` adı uzunluğu zaten söyler; ad anahtardan önce gelir.

Uzunluk şu kaynaklardan bilinir (bayt; 16 / 24 / 32 -> 128 / 192 / 256):

- WebCrypto: `generateKey` / `deriveKey` ile sabit `length` verilen anahtar; `importKey('raw', veri)`
  anahtarında `veri`nin uzunluğu (`102`);
- `randomBytes(n)` (node, noble, tweetnacl), `forge.random.getBytesSync(n)`,
  `new Uint8Array(n)`, `Buffer.alloc(n)`, `getRandomValues(new Uint8Array(n))`,
  `CryptoJS.lib.WordArray.random(n)`, `n` sabit;
- sabit metinden: `Buffer.from('..', 'hex' | 'base64' | 'utf8')`, `TextEncoder().encode('..')`,
  `CryptoJS.enc.Hex/Base64/Utf8.parse('..')`, node-forge anahtarı olarak düz metin,
  `forge.util.hexToBytes('..')`;
- KDF çıktı uzunluğu: `pbkdf2Sync`, `scryptSync`, `hkdfSync`, forge `pkcs5.pbkdf2`, crypto-js
  `PBKDF2` (`keySize` sözcük sayısıdır: 8 -> 256 bit);
- **[karar]** crypto-js'e **metin** (parola) verilen anahtar: kütüphane 256 bit anahtar türetir ->
  `AES-256-CBC` (`104`);
- uzunluğu koruyan dönüşümler (`toString('binary' | 'latin1')`) ve bilinen uzunluklu bir kaynağın
  sabit sınırlı `slice` / `subarray`'i.

Uzunluk **bilinmez** (`106`): parametre, ortam değişkeni, dosya, sabit olmayan `n`, iki olasılık,
yeniden atanan bağlama, 16/24/32 dışı uzunluk, proje fonksiyonunun dönüş değeri (WebCrypto anahtarı
için de: `await makeKey()`). Sabit izleme kuralları bölüm 7 / 10.4 / 10.5 ile aynıdır (aynı kapsam,
modül düzeyi `const`, başka dosyadan export).

## 12. Ekler (F2-9)

Bu bölüm üç konu ekler: TLS seçenek nesnesine sonradan atama, fonksiyondan dönen TLS seçenek
nesnesi ve `.then` ile alınan kütüphane. Yukarıdaki bölümlerle (10.5 "yazılan özellik bilinmez"
kuralı dahil) çelişirse TLS seçenekleri ve kütüphane bağlaması için bu bölüm geçerlidir. Bölüm 11.1'in
ad, aralık, `UNRESOLVED` ve "görünür anahtar" kuralları aynen sürer.

### 12.1 TLS seçenek nesnesine atama

TLS ayarı: `minVersion`, `maxVersion`, `ciphers`, `ecdhCurve`, `sigalgs`, `secureOptions`.

- **[karar]** `o.ayar = değer` ve `o['ayar'] = değer` (sabit anahtar), nesne literalinde yazılmış
  anahtarla aynı sayılır: görünür anahtardır. Her TLS çağrısı, nesnenin **o çağrı anındaki** halini
  görür; aynı nesneyi alan iki çağrı farklı sonuç verebilir.
- **Kesin atama:** `=` ile yapılan, çağrıyla aynı fonksiyonda (ya da ikisi de modül düzeyinde),
  çağrıdan önce gelen ve `if` / `switch` / döngü / `try` / `catch` / `?:` / `&&` / `||` / `??` içinde
  olmayan atama (bildirim ile çağrıyı birlikte içeren bloğun doğrudan deyimi). Ayarın değeri son
  kesin atamadır; literaldeki değeri ezer. Parametre olarak gelen nesneye kesin atama da değeri
  bilinir yapar (`o.minVersion = 'TLSv1.3'; tls.createServer(o)` -> TLS 1.3); o nesnenin atanmayan
  ayarları görünmez kalır.
- Değer sabit değilse (bölüm 7 / 10.4) o ayar `UNRESOLVED`.
- Çağrıdan önce, bir dal ya da döngü içinde yapılan atama o ayarı `UNRESOLVED` yapar (önceki değer
  olsun olmasın). Ardından gelen kesin atama onu yeniden bilinir yapar.
- `+=` ve diğer bileşik atamalar -> `UNRESOLVED`.
- Kesin `delete o.ayar` ayarı kaldırır (bulgu yok); dal içindeki `delete` -> `UNRESOLVED`.
- Sabit olmayan anahtarla yazma (`o[k] = v`): o ana kadar yazılmış her TLS ayarı `UNRESOLVED`;
  yazılmamış ayarlar için bulgu yok.
- Çağrıdan **sonra** gelen atama (aynı fonksiyonda, ortak döngü yoksa) o çağrıyı etkilemez. Ayarı
  yalnız sonradan yazılan nesne bulgu üretmez.
- **[karar]** Nesneyi tutan bağlamayı **başka bir fonksiyon** (iç fonksiyon, yardımcı) yazıyorsa,
  sıra izlenmez: yazılan ayar `UNRESOLVED` (değer sabit olsa da).
- Nesne modül düzeyinde, TLS çağrısı bir fonksiyon içindeyse: o fonksiyondan metinde önce gelen
  modül düzeyi kesin atamalar geçerlidir; fonksiyondan sonra gelen modül düzeyi atama ayarı
  `UNRESOLVED` yapar.

### 12.2 Fonksiyondan dönen TLS seçenek nesnesi

- `tls.createServer(build())`, `const o = build()`, `await build()` (`async` fonksiyon) ve
  `{ ...build(), port }` izlenir. `build`: aynı dosyada ya da göreli import ile gelen proje
  fonksiyonu (`function`, `const` ok / fonksiyon ifadesi); zincir (`build` başka fonksiyonun
  döndürdüğünü döndürür ya da değiştirir) dahildir. Occurrence yine TLS çağrısıdır.
- Her çağrı yeni bir nesne verir: dönen değere yapılan atamalar (12.1) yalnız o nesneyi etkiler.
  Fonksiyon içindeki atamalar da 12.1'e göre uygulanır.
- **[karar]** Birden çok `return` (ya da `?:` döndürme) varsa ayar ayar bakılır: bir ayar bütün
  yollarda aynı sabit değerle yazılıysa o değerdir; yollardan birinde farklı, eksik ya da sabit
  değilse `UNRESOLVED`; hiçbirinde yazılmamışsa bulgu yok.
- **[karar]** Fonksiyon parametresine bağlı değer `UNRESOLVED`'dır, çağıran sabit verse de.
  Parametreden gelen yayılım "içeriği bilinmeyen yayılım"dır (11.1): önceki ayarları
  `UNRESOLVED` yapar.
- Ayarın **değeri** olarak fonksiyon dönüşü (`minVersion: getMin()`) izlenmez: `UNRESOLVED` (11.2).
  İzlenen yalnız seçenek nesnesinin kendisidir.
- Paketin ya da proje dışı bir çağrının döndürdüğü nesne görünmez: bulgu yok.
- Sınıf ve nesne metotlarından dönen seçenekler bu sürümde korpusta ne beklenir ne tuzak olarak
  kullanılır.

### 12.3 `.then` ile alınan kütüphane

`kaynak.then(cb)` içinde `cb` yerinde yazılmış bir fonksiyonsa (ok ya da `function`), **ilk
parametresi** (yıkım deseni dahil: `({ sha256 }) => ...`) kaynağın çözüldüğü kütüphane bağlamasıdır.
Occurrence, `cb` içindeki kütüphane çağrısıdır; `pqtrail:api` gerçek paketin kimliğidir.

Kaynak şunlardan biri olmalıdır:

- `import('paket')`: parametre modül ad alanıdır (`import * as ns` gibi; `.default` de izlenir);
- kütüphaneyi 11.2 kurallarıyla veren proje fonksiyonu çağrısı: `async` fonksiyondan `return lib`,
  `return Promise.resolve(lib)`, `return import('paket')`, `return x.then(cb)` (burada `cb`'nin
  bütün yolları aynı kütüphane bağlamasını döndürür) ya da bunların zinciri.

Sınırlar (**[karar]**, hepsi "bulgu yok"):

- Kaynak fonksiyonun `return` yolları aynı bağlamayı vermiyorsa ya da yerel/sahte nesne veriyorsa.
- `x.ready` kütüphaneye çözülmez: `sodium.ready.then((v) => v.crypto_...)` içinde `v` kütüphane
  değildir. `sodium.ready.then(() => sodium.crypto_...())` olağan bağlamadır ve sayılır.
- `then`'in ikinci argümanı (ret işleyicisi) ve ikinci parametreler kütüphane almaz.
- Zincirde yalnız kaynağa doğrudan bağlı ilk `then` izlenir; sonraki `then`'ler izlenmez.
- Adıyla verilen geri çağırım (`load().then(handle)`), `Promise.all(...).then` ve geri çağırımda
  yeniden atanan parametre izlenmez.
- Aynı adlı import'u gölgeleyen parametre, yalnız kaynağın verdiğini taşır.
- **Kapsam dışı:** `{ lib }` gibi nesne döndüren `async` factory'ler (korpusta ne beklenir ne tuzak
  olarak kullanılır).
