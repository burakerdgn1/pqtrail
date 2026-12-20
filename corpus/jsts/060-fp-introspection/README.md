# 060-fp-introspection

FP trap: node:crypto calls that carry no algorithm usage: `getHashes`, `getCiphers`, `getCurves`, `createPublicKey`, `KeyObject.export`, `timingSafeEqual`. Expected: no components.
