async function hashPassword(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return digest;
}

function csrfToken() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return buf;
}

export { hashPassword, csrfToken };
