# 058-fp-shadowed-crypto

FP trap: `crypto` bound to a local module (`require('./crypto')`) and, inside a function, to a local object that shadows the global WebCrypto. Expected: no components.
