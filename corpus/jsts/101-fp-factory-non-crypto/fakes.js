const sodium = require('libsodium-wrappers');

const stub = {
  md: { sha256: { create: () => ({}) } },
  crypto_secretbox_easy: (m) => m,
};

exports.getForge = () => stub;

exports.getSodium = async () => ({ crypto_sign_detached: (m) => m, ready: true });

exports.pick = (real) => {
  if (real) return sodium;
  return stub;
};
