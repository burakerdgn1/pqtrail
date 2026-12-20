const crypto = require('crypto');

const BITS = 256;
const MODE = 'cbc';

const h = crypto.createHash('sha' + '256');
const c = crypto.createCipheriv(`aes-${BITS}-${MODE}`, Buffer.alloc(32), Buffer.alloc(16));

module.exports = { h, c };
