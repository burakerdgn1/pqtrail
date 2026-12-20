const CryptoJS = require('crypto-js');
const { KEY } = require('./key');

exports.a = (text, iv) => CryptoJS.AES.encrypt(text, KEY, { iv });

exports.b = (text) => CryptoJS.AES.encrypt(text, 'correct horse battery staple');

const short = CryptoJS.enc.Utf8.parse('0123456789abcdef');
exports.c = (data) => CryptoJS.AES.decrypt(data, short, { mode: CryptoJS.mode.ECB });
