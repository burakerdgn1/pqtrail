const nacl = require('tweetnacl');

exports.identity = () => nacl.sign.keyPair();

exports.attest = (msg, secretKey) => nacl.sign.detached(msg, secretKey);

exports.toPeer = (msg, nonce, theirs, mine) => nacl.box(msg, nonce, theirs, mine);

exports.atRest = (msg, nonce, key) => nacl.secretbox(msg, nonce, key);

exports.nonce = () => nacl.randomBytes(24);
