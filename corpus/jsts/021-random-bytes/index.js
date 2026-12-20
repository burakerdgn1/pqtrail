const crypto = require('crypto');

function sessionId() {
  return crypto.randomBytes(32).toString('hex');
}

function fillNonce(buf) {
  return crypto.randomFillSync(buf);
}

// Not a CSPRNG and not counted:
function jitter() {
  return Math.random() * 100;
}

module.exports = { sessionId, fillNonce, jitter };
