function getForge() {
  return require('./forge');
}

const getHashes = () => getForge().md;

module.exports = { getForge, getHashes };
