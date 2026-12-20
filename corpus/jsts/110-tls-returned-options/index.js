const https = require('https');
const tls = require('tls');
const { buildOptions, loadOptions } = require('./options');

function local() {
  return { minVersion: 'TLSv1.3' };
}

tls.createServer(buildOptions());
https.createServer({ ...buildOptions(), port: 443 });
tls.createSecureContext(local());

async function start() {
  const options = await loadOptions();
  https.createServer(options);
}

const patched = local();
patched.minVersion = 'TLSv1.1';
tls.connect(patched);

module.exports = { start };
