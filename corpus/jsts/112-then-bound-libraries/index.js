const { loadForge, loadSodium, loadHashes, viaChain } = require('./loaders');
const sodium = require('libsodium-wrappers');

loadForge().then((forge) => forge.md.sha1.create());
viaChain().then(function (lib) {
  return lib.md.md5.create();
});
loadSodium().then((na) => na.crypto_secretbox_easy('m', 'n', 'k'));
loadHashes().then(({ sha256 }) => sha256('data'));
import('node:crypto').then(({ createHash }) => createHash('sha512'));
import('node-forge').then((mod) => mod.default.md.sha256.create());

sodium.ready.then(() => {
  sodium.crypto_sign_detached('m', 'k');
});
