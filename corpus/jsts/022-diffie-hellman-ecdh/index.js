const crypto = require('node:crypto');

const dh = crypto.createDiffieHellman(2048);
dh.generateKeys();

const alice = crypto.createECDH('prime256v1');
const bob = crypto.createECDH('secp384r1');
alice.generateKeys();
bob.generateKeys();

module.exports = { dh, alice, bob };
