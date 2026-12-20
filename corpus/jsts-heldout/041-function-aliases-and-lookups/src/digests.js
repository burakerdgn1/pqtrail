const nodeCrypto = require('node:crypto');

const { createHash: makeHash } = nodeCrypto;
const makeMac = nodeCrypto.createHmac;

const BY_EXTENSION = new Map([
  ['.iso', 'sha256'],
  ['.deb', 'md5'],
]);
const ALIASES = { strong: 'sha512', weak: 'sha1' };
const KIND = 'strong';

function releaseDigest(buffer) {
  return makeHash(ALIASES[KIND]).update(buffer).digest('hex');
}

function isoDigest(buffer) {
  return makeHash(BY_EXTENSION.get('.iso')).update(buffer).digest('hex');
}

function digestFor(extension, buffer) {
  return makeHash(BY_EXTENSION.get(extension)).update(buffer).digest('hex');
}

function tag(buffer, key) {
  return makeMac('sha256', key).update(buffer).digest('hex');
}

function legacyTag(buffer) {
  return nodeCrypto['createHash']('md5').update(buffer).digest('hex');
}

module.exports = { releaseDigest, isoDigest, digestFor, tag, legacyTag };
