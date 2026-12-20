const forge = require('node-forge');

const BITS = 2048;

function newIdentity() {
  return forge.pki.rsa.generateKeyPair({ bits: BITS, e: 0x10001 });
}

function fingerprint(der) {
  const md = forge.md.sha1.create();
  md.update(der);
  return md.digest().toHex();
}

function selfSign(cert, keys) {
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificateToPem(cert);
}

module.exports = { newIdentity, fingerprint, selfSign };
