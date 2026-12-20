# 003-webhook-signatures-cjs

Category: node-crypto. Express webhook verification in CommonJS. The digest constant crosses files through `module.exports = { ... }` shorthand and a destructuring `require`.
The first HMAC call is a chain whose start (`crypto`) is one line above `.createHmac`. `verify(...)` in the middleware is a local function.
