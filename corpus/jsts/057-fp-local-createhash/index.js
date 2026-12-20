// A local helper that merely shares names with node:crypto APIs.
function createHash(kind) {
  return { kind, items: [] };
}

function sign(doc, algorithm) {
  return { ...doc, signedWith: algorithm };
}

const bucket = createHash('md5');
const signed = sign({ id: 1 }, 'RSA-SHA256');

module.exports = { bucket, signed };
