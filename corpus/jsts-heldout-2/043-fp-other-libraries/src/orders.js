const redis = require('redis');
const { sha1 } = require('./checksum');

const client = redis.createClient();

async function save(order, signer, vault) {
  await client.hSet(`order:${order.id}`, order);
  const bucket = sha1(order.id);
  signer.sign(order);
  vault.encrypt({ name: 'AES-GCM' }, order);
  return bucket;
}

module.exports = { save };
