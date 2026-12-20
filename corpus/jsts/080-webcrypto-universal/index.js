const { subtle, webcrypto } = require('./runtime');

const AES = { name: 'AES-GCM', length: 256 };

class Box {
  constructor() {
    this.subtle = webcrypto.subtle;
    this.hash = 'SHA-256';
  }
  id(d) {
    return this.subtle.digest(this.hash, d);
  }
  key() {
    return subtle.generateKey(AES, false, ['encrypt']);
  }
  seal(k, iv, d) {
    return subtle.encrypt({ ...AES, iv }, k, d);
  }
  nonce() {
    return webcrypto.getRandomValues(new Uint8Array(12));
  }
}

module.exports = { Box };
