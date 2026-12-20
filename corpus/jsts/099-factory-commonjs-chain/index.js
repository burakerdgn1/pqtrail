const provider = require('./provider');

const forge = provider.getForge();
const hashes = provider.getHashes();

exports.a = () => forge.md.sha1.create();
exports.b = () => provider.getForge().md.md5.create();
exports.c = () => hashes.sha256.create();
