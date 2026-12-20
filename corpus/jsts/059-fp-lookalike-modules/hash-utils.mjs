// Not @noble/hashes: a non-cryptographic string hash for cache keys.
export function sha256(text) {
  let h = 0;
  for (const ch of text) h = (h * 31 + ch.charCodeAt(0)) | 0;
  return h;
}
