function createHash(alg) {
  return { alg, update() { return this; }, digest() { return 'x'; } };
}

module.exports = { createHash };
