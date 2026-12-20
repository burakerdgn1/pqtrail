const crypto = require('node:crypto');
const forge = require('node-forge');

const key = forge.random.getBytesSync(32);

exports.seal = () => forge.cipher.createCipher('AES-CBC', key);

exports.open = (password, salt) => {
  const derived = crypto.pbkdf2Sync(password, salt, 100000, 16, 'sha256');
  return forge.cipher.createDecipher('AES-GCM', derived.toString('binary'));
};

exports.stream = (other) => forge.cipher.createCipher('AES-CTR', other);
