const EC = require('elliptic').ec;
const NodeRSA = require('node-rsa');

const curve = new EC('secp256k1');

exports.sign = (digestHex, privHex) => curve.keyFromPrivate(privHex).sign(digestHex).toDER('hex');

exports.licenseKey = () => new NodeRSA({ b: 1024 });
