const { loadForge } = require('./load-forge');

function checksum(buf) {
  const forge = loadForge();
  const md = forge.md.sha1.create();
  md.update(buf);
  return md.digest().toHex();
}

module.exports = { checksum };
