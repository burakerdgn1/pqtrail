# External corpus measurement

Two Python 3 (stdlib only) scripts. Both only read the external corpus. They were written
without looking at the scanner, so that no matching rule is fitted to its output.

```
python3 convert.py ~/Code/pqtrail-corpus-ext /tmp/ext-converted   # out dir outside the corpus
python3 match.py /tmp/ext-converted <results-dir> report.json [--allow-missing]
```

## Scanner results

One file per sample: `<results>/<sample>.cbom.json`, `<results>/<sample>.json` or
`<results>/<sample>/expected.cbom.json`, in the CycloneDX shape of
`corpus/jsts/*/expected.cbom.json`. Read by `load_findings` (the one function to adapt):

- `components[]` with `type: cryptographic-asset` and `assetType` `algorithm` or `protocol`
  (certificates and keys are ignored);
- `name`, `cryptoProperties.algorithmProperties.primitive`, property `pqtrail:resolution`;
- `evidence.occurrences[]`: `location` (relative to the sample folder, e.g. `src/a.ts`),
  `line`, `additionalContext` (first word is the API id);
- API hint: that word, else the component's only `pqtrail:api`. Optional.

A sample without a result file is an error unless `--allow-missing` is given.

## Label mapping (convert.py)

Output per sample: `expected.cbom.json` (measurement format, no columns) and `meta.json`
(half, original api/algorithm/primitive, library, test flag, traps). `match.py` reads
`meta.json`.

| labels.json | pqtrail |
|---|---|
| `resolved: false` or algorithm null | `UNRESOLVED` |
| `EdDSA/Ed25519`, `EdDSA` | `Ed25519` |
| `ECDH/P-256`, `ECDSA/secp256k1` | `ECDH-P-256`, `ECDSA-secp256k1` |
| `ECDSA/SHA-384` (no curve in the call) | `ECDSA` |
| `HMAC-SHA256`, `HMAC-SHA512-256` | `HMAC-SHA-256`, `HMAC-SHA-512-256` |
| `PBKDF2-SHA512`, `HKDF-SHA256` | `PBKDF2-HMAC-SHA-512`, `HKDF-SHA-256` |
| `argon2id` | `Argon2id` |
| JWS `HS*`, `RS*`, `PS*`, `ES*` | CONVENTIONS section 5 table |
| `RSA-SHA256` | `RSASSA-PKCS1-SHA-256` |
| `RSA-OAEP-SHA256` | `RSA-OAEP` |
| `RSA` with `keySizeBits` | `RSA-<bits>` |
| `UUIDv4`, `UUIDv4/CSPRNG` | `CSPRNG` |
| `tweetnacl.box`, `box.open` (one label) | two: `X25519` and `XSalsa20-Poly1305` (CONVENTIONS 10.3) |
| anything else | unchanged |

The primitive is the one CONVENTIONS gives for the name; the labelled one is kept in
`origPrimitive`. Unresolved cipher, jose and jsonwebtoken labels get `unknown` (CONVENTIONS 5);
other unresolved labels and names CONVENTIONS does not list keep the labelled primitive.

## Matching (match.py), one-to-one

Each tier is a maximum matching with minimum total cost (line distance, then primitive).

1. **match**: same file, line distance <= 1, identical name (`UNRESOLVED` with `UNRESOLVED`).
2. **labelling-rule difference**, not a scanner error, with sub-reasons:
   - `line`: same file and name, further than 1 line, at most 10, and both lines inside one
     call expression or method chain (bracket count);
   - `name`: the same algorithm spelled differently (table below);
   - primitive: listed separately (`primitive`) for every pair, in either tier, whose finding
     primitive differs from the converted or from the originally labelled one.
3. Everything else: FN (label) and FP (finding). A different family, a different size or
   hash, and resolved against unresolved are always errors.

Naming equivalences:

| equivalence | where | basis |
|---|---|---|
| case, `-`, `_`, `/` ignored (`SHA256` = `SHA-256`) | any API | CONVENTIONS 4, algorithm strings are normalised |
| `EdDSA/Ed25519` = `Ed25519` | any | label spelling against the corpus name |
| `PBKDF2-SHA-x` = `PBKDF2-HMAC-SHA-x` | any | same |
| `RSA-SHAx` = `RSASSA-PKCS1(-v1_5)-SHA-x` | any | CONVENTIONS 5 |
| `AES-<bits>-<mode>` = `AES-<mode>` | only APIs below | CONVENTIONS 4, family-level names |
| `HMAC-SHA-x` = `HMAC`; `ECDSA-<curve>` = `ECDSA`; `ECDH-<curve>` = `ECDH` | only APIs below | same |
| `RSA-PSS-SHA-x` = `RSA-PSS`; `RSASSA-PKCS1-SHA-x` = `RSASSA-PKCS1` | only APIs below | same |
| `BLAKE2b-<len>` = `BLAKE2b` | `@noble` blake2b | CONVENTIONS 10.2 |
| `ECDH-<curve>` = `ECDH` | `subtle.deriveKey/deriveBits` | CONVENTIONS 5 (curve in key) |

"APIs below" are those where the dropped parameter comes from a key or option, not from the
algorithm named in the call: `subtle.encrypt/decrypt/sign/verify/importKey/wrapKey/unwrapKey`,
`crypto-js.AES.*`, `node-forge.cipher.*`, `@noble/hashes` blake2b. For `createCipheriv`,
`generateKey` and the like a missing size is an error.

## Reported figures

- precision and recall count tier 1 + tier 2; `...Strict` counts tier 1 only;
- total, per half, per library. FP library: the finding's API hint, else the nearest labelled
  usage in the same file, else `unknown`;
- `trapFP`: unmatched findings within 1 line of a trap (also counted in FP);
- unresolved share of findings and of labels; `resolvableLabelsGotUnresolved`;
- `...ConventionAdjusted`: a sensitivity figure, not the headline. Some labels conflict with
  CONVENTIONS in substance (`randomUUID` and `importKey` of a KDF base key are "not counted"
  there; `createSign('sha256')` is `UNRESOLVED`, `subtle.generateKey` for RSA is
  `RSA-<bits>`, `argon2.verify` is `Argon2` there). The adjusted figure drops the "not counted"
  ones when unmatched and accepts the CONVENTIONS name for the others
  (`conventionAlternative` in `meta.json` and in the dumps);
- `outsideConventions` marks `tls`/`https` labels: CONVENTIONS defines no names for them.
