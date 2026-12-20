# 078-promisified-kdf

`util.promisify(crypto.fn)` is still that node:crypto function; the key type follows through `await`.
FP trap: a project function called `promisify` is not.
