const { createCipheriv, createHash, randomBytes } = require('crypto');
const config = require('../config/production');
const legacy = require('../config/base');

exports.encryptBackup = (data, key) => {
  if (key.length !== config.keyBytes) throw new RangeError('wrong key length');
  const iv = randomBytes(16);
  const cipher = createCipheriv(config.cipher, key, iv);
  return Buffer.concat([iv, cipher.update(data), cipher.final()]);
};

exports.manifestDigest = (data) => createHash(config.digest).update(data).digest('hex');

exports.legacyDigest = (data) => createHash(legacy.digest).update(data).digest('hex');
