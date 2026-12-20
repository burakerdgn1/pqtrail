const { createHash } = require('node:crypto');
const { fingerprint } = require('./digest');

const expected = createHash('sha256').update('abc').digest('hex');
if (fingerprint('abc') !== expected) throw new Error('mismatch');
