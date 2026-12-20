const { createHash, createHmac, createCipheriv } = require('node:crypto');

const SETTINGS = { sign: { mac: 'sha256' }, digests: ['md5', 'sha1'] };
const { sign: { mac }, cipher = 'aes-128-gcm' } = SETTINGS;
const [, second] = SETTINGS.digests;
const { digests: [first], ...others } = SETTINGS;

const a = (k) => createHmac(mac, k);
const b = (k, iv) => createCipheriv(cipher, k, iv);
const c = () => createHash(second);
const d = () => createHash(first);
const e = (k) => createHmac(others.sign.mac, k);

// The source is not constant, so the default value does not decide.
const { HASH_ALG = 'sha256' } = process.env;
const f = () => createHash(HASH_ALG);

module.exports = { a, b, c, d, e, f };
