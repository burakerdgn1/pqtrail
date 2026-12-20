# 014-browser-encrypted-notes

Category: webcrypto. Browser notes encryption through `window.crypto`, with algorithm objects from an imported nested config object; one of them is spread into the KDF parameters. The PBKDF2 base key import is not counted.

Contract gap: `window.crypto` is not named in CONVENTIONS, but in a browser it is the same global object as `globalThis.crypto`. Object spread is not named either; here it contributes the only `name` and `hash`.
