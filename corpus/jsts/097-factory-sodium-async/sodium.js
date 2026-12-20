const _sodium = require('libsodium-wrappers');

async function getSodium() {
  await _sodium.ready;
  return _sodium;
}

module.exports = { getSodium };
