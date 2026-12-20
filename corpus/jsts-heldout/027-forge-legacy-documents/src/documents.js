const forge = require('node-forge');

const { md, util, pkcs5 } = forge;

const DIGESTS = { archive: 'sha512', invoice: 'sha1' };

function fingerprintInvoice(bytes) {
  return md.sha1.create().update(bytes).digest().toHex();
}

function fingerprintArchive(bytes) {
  const digest = forge.md.sha512.create();
  digest.update(bytes);
  return digest.digest().toHex();
}

function documentKey(password, saltHex) {
  return pkcs5.pbkdf2(password, util.hexToBytes(saltHex), 50000, 32, 'sha256');
}

function authenticate(bytes, key) {
  const hmac = forge.hmac.create();
  hmac.start('sha256', key);
  hmac.update(bytes);
  return hmac.digest().toHex();
}

function label(kind) {
  return `${kind} (${DIGESTS[kind] || 'unknown'})`;
}

module.exports = { fingerprintInvoice, fingerprintArchive, documentKey, authenticate, label };
