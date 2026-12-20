const forge = require('node-forge');

function fingerprint(pem) {
  const md = forge.md.sha256.create();
  md.update(pem);
  return md.digest().toHex();
}

function issueKey() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048 });
}

module.exports = { fingerprint, issueKey };
