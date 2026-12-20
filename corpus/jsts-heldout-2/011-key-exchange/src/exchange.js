const crypto = require('crypto');

const GROUP_BITS = 2048;
const CURVE = ['prime', '256v1'].join('');

exports.ffdhe = () => crypto.createDiffieHellman(GROUP_BITS);

exports.fromPeer = (prime) => crypto.createDiffieHellman(Buffer.from(prime, 'base64'));

exports.ecdh = () => {
  const node = crypto.createECDH(CURVE);
  node.generateKeys();
  return node;
};

exports.chain = () => crypto.createECDH('secp256k1');
