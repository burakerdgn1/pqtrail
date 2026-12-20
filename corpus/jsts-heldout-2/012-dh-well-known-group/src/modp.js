const { getDiffieHellman } = require('node:crypto');

module.exports = function peer() {
  const dh = getDiffieHellman('modp14');
  dh.generateKeys();
  return dh;
};
