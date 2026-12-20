function digestWith(crypto, data) {
  return crypto.createHash('md5').update(data).digest('hex');
}

module.exports = { digestWith };
