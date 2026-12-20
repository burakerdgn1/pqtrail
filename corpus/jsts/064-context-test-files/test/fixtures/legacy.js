const crypto = require('node:crypto');

// Only test data uses MD5: every occurrence of this asset is test code.
module.exports = crypto.createHash('md5').update('fixture').digest('hex');
