export async function request(path, body) {
  const res = await fetch(`https://gateway.invalid${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`gateway ${res.status}`);
  return res.json();
}
