const { randomBytes } = require('node:crypto');
const forge = require('node-forge');

const fromEnv = Buffer.from(process.env.KEY, 'hex').toString('binary');
exports.a = () => forge.cipher.createCipher('AES-CBC', fromEnv);

exports.b = (size) => forge.cipher.createCipher('AES-CBC', randomBytes(size));

const either = randomBytes(process.env.STRONG ? 32 : 16);
exports.c = () => forge.cipher.createCipher('AES-CBC', either);

let rotating = '0123456789abcdef';
exports.rotate = (next) => { rotating = next; };
exports.d = () => forge.cipher.createCipher('AES-CBC', rotating);

exports.e = () => forge.cipher.createCipher('AES-CBC', '0123456789abcdefghij');

const makeKey = () => forge.random.getBytesSync(32);
exports.f = () => forge.cipher.createCipher('AES-CBC', makeKey());
