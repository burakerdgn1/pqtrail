const { createHash } = require('node:crypto');
const { tokenId } = require('./token');

const expected = createHash('sha256').update('abc').digest('hex');
if (tokenId('abc') !== expected) throw new Error('mismatch');
