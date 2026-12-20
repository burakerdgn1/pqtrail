const forge = require('node-forge');

function legacyDigests(text) {
  const s1 = forge.md.sha1.create();
  s1.update(text);
  const m5 = forge.md.md5.create();
  m5.update(text);
  return [s1.digest().toHex(), m5.digest().toHex()];
}

const keypair = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });

module.exports = { legacyDigests, keypair };
