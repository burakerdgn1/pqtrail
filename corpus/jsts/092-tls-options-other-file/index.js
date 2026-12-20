const https = require('https');
const tls = require('tls');
const config = require('./tls-config');

https.createServer(config, (req, res) => res.end()).listen(8443);

function open(host) {
  return tls.connect({ ...config, host, port: 443 });
}

module.exports = { open };
