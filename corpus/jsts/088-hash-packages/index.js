const md5 = require('md5');
const { sha256 } = require('js-sha256');
const createHash = require('create-hash');
const createHmac = require('create-hmac');
const shajs = require('sha.js');

const etag = (body) => md5(body);
const id = (text) => sha256(text);
const mac = (key, text) => sha256.hmac(key, text);
const legacy = (buf) => createHash('sha1').update(buf).digest();
const tag = (key, buf) => createHmac('sha256', key).update(buf).digest();
const strong = (buf) => shajs('sha512').update(buf).digest('hex');
const any = (alg, buf) => createHash(alg).update(buf).digest();

module.exports = { etag, id, mac, legacy, tag, strong, any };
