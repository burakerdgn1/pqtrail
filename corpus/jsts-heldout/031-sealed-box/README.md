# 031-sealed-box

Category: noble. X25519 sealed box mixing @noble packages and node:crypto randomness. The hash and key agreement calls are nested.

Contract gap: `@noble/ciphers` is not in the CONVENTIONS library list. The occurrence is the cipher constructor call (it carries key and algorithm); `.encrypt` / `.decrypt` on its result are instance methods.
