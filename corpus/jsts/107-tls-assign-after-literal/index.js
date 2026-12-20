const https = require('https');
const http2 = require('http2');
const tls = require('tls');

const web = { port: 443 };
web.minVersion = 'TLSv1.2';
web.ciphers = 'ECDHE-RSA-AES128-GCM-SHA256';
https.createServer(web);

const raw = { minVersion: 'TLSv1', maxVersion: 'TLSv1.2' };
raw.minVersion = 'TLSv1.2';
raw['maxVersion'] = 'TLSv1.3';
tls.createServer(raw);

const h2 = {};
h2.ecdhCurve = 'X25519:secp384r1';
h2['ciphers'] = 'AES128-SHA';
http2.createSecureServer(h2);

function listen(userOptions) {
  userOptions.minVersion = 'TLSv1.3';
  return tls.createSecureContext(userOptions);
}

module.exports = { listen };
