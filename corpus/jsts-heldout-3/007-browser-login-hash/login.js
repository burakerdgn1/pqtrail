export async function loginDigest(passwordBytes) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const digest = await crypto.subtle.digest('SHA-256', passwordBytes);
  return { salt, digest };
}
