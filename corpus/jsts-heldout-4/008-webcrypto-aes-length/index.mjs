const RAW = new Uint8Array(32);

async function importFixed() {
  return crypto.subtle.importKey('raw', RAW, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function sealFixed(iv, data) {
  const key = await importFixed();
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}

async function sealUnknown(key, iv, data) {
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}

export { sealFixed, sealUnknown };
