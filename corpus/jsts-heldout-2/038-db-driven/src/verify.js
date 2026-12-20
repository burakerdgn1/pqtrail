const crypto = require('crypto');

async function verifyUpload(db, req) {
  const record = await db.files.findById(req.params.id);
  const actual = crypto.createHash(record.checksumAlgorithm).update(req.body).digest('hex');
  return actual === record.checksum;
}

function verifyCallback(req, secret) {
  const [scheme, value] = req.get('x-signature').split('=');
  return crypto.createHmac(scheme, secret).update(req.rawBody).digest('hex') === value;
}

function deriveFor(tenant, password) {
  return crypto.pbkdf2Sync(password, tenant.salt, tenant.rounds, 32, tenant.digest);
}

module.exports = { verifyUpload, verifyCallback, deriveFor };
