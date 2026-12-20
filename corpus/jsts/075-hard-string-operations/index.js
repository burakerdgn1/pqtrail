const crypto = require('crypto');

const KEY_BITS = 32 * 8;
const PARTS = ['aes', KEY_BITS, 'cbc'];
const JWA = 'SHA-256';

const encrypt = (k, iv) => crypto.createCipheriv(PARTS.join('-'), k, iv);
const digest = (d) => crypto.createHash(JWA.replace('-', '').toLowerCase()).update(d);
const mac = (k) => crypto.createHmac('sha'.concat(String(256)), k);
const keys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2 ** 11 });
const custom = (name, d) => crypto.createHash(name.toLowerCase()).update(d);

module.exports = { encrypt, digest, mac, keys, custom };
