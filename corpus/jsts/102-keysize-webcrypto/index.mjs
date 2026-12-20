export async function cbc(iv, data) {
  const key = await crypto.subtle.generateKey({ name: 'AES-CBC', length: 128 }, false, ['encrypt']);
  return crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data);
}

export async function gcm(iv, data) {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}

export function open(key, iv, data) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
}
