const forge = require('node-forge');

const local = { md: { sha1: { create: () => null } } };

exports.loadReal = async () => forge;
exports.loadLocal = async () => local;
exports.loadEither = async (real) => (real ? forge : local);
exports.mapped = () => Promise.resolve(forge).then(() => local);
