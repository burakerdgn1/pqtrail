const crypto = require('crypto');

function digestWith(alg, data) {
  return crypto.createHash(alg).update(data).digest('hex');
}

// Only caller passes a constant, but interprocedural flow is out of scope: unresolved.
const id = digestWith('sha1', 'hello');

module.exports = { id };
