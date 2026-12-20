# Issue draft: JavaScript / TypeScript detection for sonar-cryptography

Status: **no new issue was opened**. A comment was posted on the existing
issue #521: https://github.com/cbomkit/sonar-cryptography/issues/521#issuecomment-7881427373.
There is no maintainer reply yet. The current sonar-cryptography tree was
not downloaded (pqtrail download rules). The design below is based on
pqtrail's JS/TS scanner, its published measurements, and the role PLAN.md
gives sonar-cryptography: Java, Python and Go today; JS/TS as a later
contribution.

## Title

Add JavaScript and TypeScript cryptographic API detection

## Summary

sonar-cryptography detects cryptographic APIs and emits CycloneDX CBOM
assets. It currently covers languages whose front-end is the Java/ANTLR
stack used by the project. JavaScript and TypeScript need a different
front-end: module origin, aliases and constant propagation decide whether
`c.createSign(alg)` is `node:crypto` and which algorithm `alg` names.

This issue proposes a JS/TS detector whose acceptance test is a public
ground-truth corpus, not a handful of snippets.

## Why type information matters

A correct finding needs:

1. The call is the cryptographic API, not a same-named local function.
2. The algorithm argument after aliases, `require` / `import`, and simple
   constant propagation.
3. An explicit unresolved asset when the algorithm cannot be known
   statically. Guessing inflates precision and hides inventory gaps.

Regex and syntax-only walks miss re-exports and cross-file constants.
A TypeScript Program + TypeChecker can resolve those. An ANTLR JavaScript
grammar can parse the files; it does not by itself give the checker.

## Proposed shape

- Keep sonar-cryptography's CBOM emission and rule catalogue.
- Add a JS/TS front-end that resolves the callee to a module specifier
  (`node:crypto`, `crypto`, WebCrypto, and a documented package list).
- Count one occurrence at the call that carries the algorithm.
- Emit `unresolved` rather than a guessed algorithm name.
- Do not execute the scanned code.

Initial API surface, matching pqtrail's scanner catalogue:

- `node:crypto` hashes, HMAC, ciphers, sign/verify, ECDH, DH, KDF, RSA
  key transport, random bytes
- WebCrypto `subtle` digest, sign, encrypt, derive, generateKey, importKey
- Documented packages: `jose`, `jsonwebtoken`, `node-forge`, `crypto-js`,
  `bcrypt` family, `tweetnacl`, libsodium wrappers, `elliptic`,
  `@noble/*`, `node-rsa`, `hash.js`

TLS configuration in JS (`tls.createServer`, `https`) is a separate
occurrence class: protocol, cipher suite and group, not only the
certificate API.

## Corpus and measurements

These numbers are pqtrail's JS/TS scanner, not sonar-cryptography. They
show what a typed detector achieved on published corpora, and where it
still fails. They are the proposed acceptance baseline for a contribution,
not a claim about the current sonar-cryptography release.

| Corpus | Date | Precision | Recall | Notes |
| --- | --- | --- | --- | --- |
| External independent corpus, 60 samples, 252 labels | 17.12.2026 | **0.933** | **0.833** | Target 0.95 / 0.90 was not met. Frozen. Traps: 0 false positives in 38 traps. Unresolved findings: 19 / 225. |
| Held-out corpus, first use, 58 samples, 186 occurrences | 16.12.2026 | 0.888 | 0.769 | Same model family as the scanner author; not fully independent. Contract-covered subset: 0.913 / 0.913. |
| Internal development corpus | ongoing `make check` | threshold 0.95 | threshold 0.90 | In-sample. F6 close reported TP=366 FP=0 FN=0; that is not a general success rate. |

The external measurement is the number to quote. The internal 1.0 / 1.0
figure must not be presented as overall accuracy.

Known gaps from the held-out first measurement, useful as contribution
tests: unsupported packages at that date, jose JWE, forge pbkdf2/hmac/random,
spread, `Object.freeze`, nested destructuring, re-exported namespaces.

## Acceptance proposal

1. A public JS/TS corpus with expected CBOM assets, occurrence line and
   algorithm name.
2. Precision and recall reported separately for resolved and unresolved
   assets.
3. Zero findings on a trap set of non-crypto APIs with crypto-like names.
4. Unresolved when the algorithm is not statically known.
5. No execution of the scanned program.

pqtrail can offer its corpus conventions and measurement method. It should
not be a runtime dependency of sonar-cryptography.

## Out of scope for a first contribution

- Changing sonar-cryptography's Java/Python/Go detectors
- Policy evaluation (TR-02102, CBOMkit OPA)
- Executing npm packages during the scan
