# Open points for a second version of CONVENTIONS.md

`CONVENTIONS.md` is unchanged and stays in force. This list collects gaps that an independent
check of labels found on 2026-12-24. None of them is decided here; Burak decides whether and how
a version 2 closes them. A version 2 needs a new mapping version and a new measurement: figures
under the two versions are not comparable.

It names rules only. Where the gaps were met is not said here, because agents that change the
scanner read this folder (AGENTS.md, R8).

| # | Gap | What the text says now | Question |
|---|---|---|---|
| 1 | WebCrypto `subtle.wrapKey` / `unwrapKey` with `AES-KW` | 10.2 has the name AES-KW; neither 5 nor 10.3 has a row for the two methods, and "Not counted" does not list them | Count the wrapping algorithm? For `unwrapKey` also the algorithm of the unwrapped key, as `importKey` does? |
| 2 | node:crypto `createMac('poly1305', ...)` | 10.2 has the name Poly1305; no API row, not in "Not counted" | Add a row for `createMac` (Poly1305, and what else the function accepts)? |
| 3 | `http_ece` | The package does ECDH, HKDF and AES-GCM, but is not in the list of 5 and 10.3 | Add the library, or say that libraries outside the list are out of scope? |
| 4 | `window.crypto` (and `self.crypto`) | 6 names the global `crypto` and `globalThis.crypto` only | Are they the same global WebCrypto object? They have been read that way |
| 5 | node-forge `pki.rsa.generateKeyPair` with a size that is not constant | 5 gives the family level `RSA` for a non-constant `modulusLength` of node:crypto; the node-forge row does not repeat it | Does the family level hold for every library? It has been read that way |

One more point became clear when labels were corrected on the same day:

| # | Gap | What the text says now | Question |
|---|---|---|---|
| 6 | The algorithm is constant, a parameter is given but cannot be resolved | 7 says UNRESOLVED; 10.2 has "PBKDF2 (hash not stated)" and similar rows | Burak's decision for labels: the family-level name where 10.2 has a row for it. Rows for a hash or curve that is not constant (HMAC, HKDF, EC keys) are missing in 10.2 (section 4 has some family-level names), so these stay UNRESOLVED. Should all of them follow one rule? |
