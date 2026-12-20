// Uses the global WebCrypto object; nothing is imported.
export async function etag(bytes) {
  const buf = await crypto.subtle.digest('SHA-256', bytes);
  return Buffer.from(buf).toString('hex');
}

export async function strongEtag(bytes) {
  return crypto.subtle.digest({ name: 'SHA-384' }, bytes);
}
