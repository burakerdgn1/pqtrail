const tls = require('tls');

function dial(port) {
  return tls.connect({
    host: '127.0.0.1',
    port,
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2',
  });
}

module.exports = { dial };
