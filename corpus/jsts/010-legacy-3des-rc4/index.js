const crypto = require('crypto');

function tripleDes(key, iv, data) {
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function arcfour(key, data) {
  const c = crypto.createCipheriv('rc4', key, null);
  return c.update(data);
}

module.exports = { tripleDes, arcfour };
