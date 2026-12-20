'use strict';

const { RuleTester } = require('eslint');
const rule = require('../rules/no-weak-hash');

new RuleTester().run('no-weak-hash', rule, {
  valid: [
    "const crypto = require('crypto'); crypto.createHash('sha256');",
    `import { createHash } from 'node:crypto';
     createHash('sha512').update(data).digest('hex');`,
  ],
  invalid: [
    {
      code: `
        const crypto = require('crypto');
        crypto.createHash('md5').update(input);
      `,
      errors: [{ messageId: 'weak' }],
    },
    { code: 'require("crypto").createHash("sha1")', errors: 1 },
  ],
});
