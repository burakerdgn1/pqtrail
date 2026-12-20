const crypto = require('node:crypto');

const supportsMd5 = crypto.getHashes().includes('md5');
const ciphers = crypto.getCiphers().filter((c) => c.startsWith('aes'));
const curves = crypto.getCurves();

function loadKey(pem) {
  const key = crypto.createPublicKey(pem);
  return key.export({ type: 'spki', format: 'der' });
}

const same = (a, b) => crypto.timingSafeEqual(a, b);

module.exports = { supportsMd5, ciphers, curves, loadKey, same };
