const fs = require('node:fs');
const https = require('node:https');
const tls = require('node:tls');

const key = fs.readFileSync('key.pem');
const cert = fs.readFileSync('cert.pem');

https.createServer({ key, cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3' }, (req, res) => {
  res.end('ok');
}).listen(8443);

tls.createServer({ key, cert, minVersion: 'TLSv1.1' }).listen(8444);

tls.createSecureContext({
  key,
  cert,
  maxVersion: 'TLSv1.2',
});
