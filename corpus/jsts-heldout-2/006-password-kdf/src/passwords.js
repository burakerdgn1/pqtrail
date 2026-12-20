const crypto = require('node:crypto');
const util = require('node:util');

const pbkdf2 = util.promisify(crypto.pbkdf2);
const scrypt = util.promisify(crypto.scrypt);

const POLICY = { digest: 'sha512', iterations: 210000, length: 64 };

exports.hashPassword = async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await pbkdf2(password, salt, POLICY.iterations, POLICY.length, POLICY.digest);
  return `${salt.toString('hex')}:${key.toString('hex')}`;
};

exports.checkOld = function checkOld(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha1');
};

exports.wrapKey = async (passphrase, salt) => scrypt(passphrase, salt, 32);
