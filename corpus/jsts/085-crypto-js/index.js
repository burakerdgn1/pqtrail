const CryptoJS = require('crypto-js');
const sha256 = require('crypto-js/sha256');

const encrypt = (text, key, iv) => CryptoJS.AES.encrypt(text, key, { iv, padding: CryptoJS.pad.Pkcs7 });
const decrypt = (data, pass) => CryptoJS.AES.decrypt(data, pass).toString(CryptoJS.enc.Utf8);
const oldToken = (text, key) => CryptoJS.TripleDES.encrypt(text, key);
const md5 = (text) => CryptoJS.MD5(text).toString();
const id = (text) => sha256(text).toString(CryptoJS.enc.Hex);
const mac = (text, key) => CryptoJS.HmacSHA256(text, key);
const derive = (p, s) => CryptoJS.PBKDF2(p, s, { keySize: 8, hasher: CryptoJS.algo.SHA512 });
const custom = (text, key, cfg) => CryptoJS.algo.HMAC.create(cfg.hasher, key).update(text);

module.exports = { encrypt, decrypt, oldToken, md5, id, mac, derive, custom };
