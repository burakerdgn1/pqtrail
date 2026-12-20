# 041-function-aliases-and-lookups

Category: constant-propagation. Functions taken from the module by destructuring, by property read and by a string key; algorithm names from an object and a `Map`.
`BY_EXTENSION.get(extension)` has a parameter as key: UNRESOLVED.

Contract gap: `Map#get` with a constant key on a module-level `Map` that is never written is constant in fact, but a `Map` is not an object literal; CONVENTIONS could also be read as UNRESOLVED (`isoDigest`).
