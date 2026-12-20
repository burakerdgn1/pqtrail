const base = () => ({ minVersion: 'TLSv1.2' });

function buildOptions() {
  const options = base();
  options.ciphers = 'ECDHE-ECDSA-AES256-GCM-SHA384';
  return options;
}

async function loadOptions() {
  return { maxVersion: 'TLSv1.3', ecdhCurve: 'X25519' };
}

module.exports = { buildOptions, loadOptions };
