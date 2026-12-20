const nacl = require('tweetnacl');
const { ec: EC } = require('elliptic');

const curve = new EC('secp256k1');

const keys = () => nacl.sign.keyPair();
const sign = (m, sk) => nacl.sign.detached(m, sk);
const shared = (sk, pk) => nacl.scalarMult(sk, pk);
const digest = (m) => nacl.hash(m);
const nonce = () => nacl.randomBytes(24);
// Methods of the curve object are not counted: `new EC(...)` names the algorithm.
const ethSign = (hash, sk) => curve.keyFromPrivate(sk).sign(hash);
const withCurve = (name) => new EC(name).genKeyPair();

module.exports = { keys, sign, shared, digest, nonce, ethSign, withCurve };
