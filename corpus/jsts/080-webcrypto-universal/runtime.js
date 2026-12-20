// Node < 19 has no global WebCrypto object.
const webcrypto = globalThis.crypto ?? require('node:crypto').webcrypto;

module.exports = { webcrypto, subtle: webcrypto.subtle };
