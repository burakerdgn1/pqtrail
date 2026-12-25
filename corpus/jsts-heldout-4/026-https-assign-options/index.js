'use strict';

const https = require('https');

const options = {
  key: 'test-only-not-a-secret',
  cert: 'test-only-not-a-secret',
  minVersion: 'TLSv1.1',
  maxVersion: 'TLSv1.2',
  ciphers: 'AES128-SHA'
};

options.minVersion = 'TLSv1.2';
options.ciphers = 'ECDHE-ECDSA-AES256-GCM-SHA384';

function listen() {
  return https.createServer(options, (req, res) => {
    res.end('ok');
  });
}

module.exports = { listen };
