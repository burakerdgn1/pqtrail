const { getForge, getSodium, pick } = require('./fakes');

const forge = getForge();
forge.md.sha256.create();

async function run(message, key) {
  const fake = await getSodium();
  fake.crypto_sign_detached(message, key);
  pick(process.env.REAL).crypto_secretbox_easy(message, key, key);
}

module.exports = { run };
