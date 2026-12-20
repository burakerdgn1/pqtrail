const crypto = require('./crypto');

function fakeId(data) {
  return crypto.createHash('md5').digest();
}

module.exports = { fakeId };
