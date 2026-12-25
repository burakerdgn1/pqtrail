// synthetic example for tools/cbommatch
const crypto = require('crypto');
const tls = require('tls');
exports.digest = (data) => crypto.createHash('sha256').update(data).digest('hex');
exports.keys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
exports.ecdh = () => crypto.createECDH('prime256v1');
exports.seal = (key, iv) => crypto.createCipheriv('aes-256-gcm', key, iv);
exports.sign = (key, data) => crypto.createSign('RSA-SHA256').update(data).sign(key);
exports.server = () => tls.createServer({
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.2',
  ciphers: 'ECDHE-RSA-AES128-GCM-SHA256',
});
