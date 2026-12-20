const { createHash, randomFillSync } = require('./lib/node');

const PART = { digest: 'md5' };
const { digest: partDigest } = PART;

function partHeader(chunk) {
  return createHash(partDigest).update(chunk).digest('base64');
}

function objectDigest(chunks) {
  const h = createHash('SHA' + '256');
  for (const chunk of chunks) h.update(chunk);
  return h.digest('hex');
}

function boundary() {
  return randomFillSync(Buffer.alloc(12)).toString('hex');
}

module.exports = { partHeader, objectDigest, boundary };
