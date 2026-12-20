const forge = require('node-forge');
const _sodium = require('libsodium-wrappers');

async function loadForge() {
  return forge;
}

const loadSodium = () => _sodium.ready.then(() => _sodium);
const loadHashes = () => import('@noble/hashes/sha256');
const viaChain = () => loadForge();

module.exports = { loadForge, loadSodium, loadHashes, viaChain };
