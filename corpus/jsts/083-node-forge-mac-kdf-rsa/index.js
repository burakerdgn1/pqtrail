const forge = require('node-forge');

function tag(key, data) {
  const hmac = forge.hmac.create();
  hmac.start('sha256', key);
  hmac.update(data);
  return hmac.digest().toHex();
}

function derive(password) {
  const salt = forge.random.getBytesSync(16);
  return forge.pkcs5.pbkdf2(password, salt, 100000, 32, 'sha256');
}

function wrap(pem, secret) {
  const publicKey = forge.pki.publicKeyFromPem(pem);
  return publicKey.encrypt(secret, 'RSA-OAEP');
}

function signData(pem, data) {
  const md = forge.md.sha256.create();
  md.update(data, 'utf8');
  const privateKey = forge.pki.privateKeyFromPem(pem);
  return privateKey.sign(md);
}

module.exports = { tag, derive, wrap, signData };
