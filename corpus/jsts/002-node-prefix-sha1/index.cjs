const nodeCrypto = require('node:crypto');

const digest = nodeCrypto.createHash('sha1').update('payload').digest('hex');
console.log(digest);
