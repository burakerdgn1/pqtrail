// Local module that happens to be called crypto; it does no cryptography.
module.exports = {
  createHash: (name) => ({ name, update: () => ({ digest: () => name }) }),
  randomBytes: (n) => '0'.repeat(n),
};
