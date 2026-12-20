const crypto = require('node:crypto');

module.exports = (data) => crypto.createHash('sha512').update(data).digest();
