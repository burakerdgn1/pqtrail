'use strict';

const forge = require('node-forge');

function fingerprint(bytes) {
  const md = forge.md.sha256.create();
  md.update(bytes);
  return md.digest().toHex();
}

function makeRsa() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048 });
}

function wrap(plain) {
  const key = forge.random.getBytesSync(32);
  const cipher = forge.cipher.createCipher('AES-CBC', key);
  cipher.start({ iv: forge.random.getBytesSync(16) });
  cipher.update(forge.util.createBuffer(plain));
  cipher.finish();
  return cipher.output;
}

module.exports = { fingerprint, makeRsa, wrap };
