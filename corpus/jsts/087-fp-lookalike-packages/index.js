const CryptoJS = require('./crypto-js');
const md5 = require('md5-file-name');
const nacl = require('tweetnacl-util');
const { promisify } = require('./util');
const { createHash } = require('./crypto-stub');

const a = (t) => CryptoJS.MD5(t);
const b = (t) => md5(t);
const c = (t) => nacl.hash(t);
const d = promisify(createHash)('md5');

class Report {
  createHash(name) { return `#${name}`; }
  sign(algorithm) { return this.createHash(algorithm); }
}
const e = new Report().createHash('sha1');
const f = { subtle: { digest: (alg) => alg } }.subtle.digest('SHA-1');

module.exports = { a, b, c, d, e, f };
