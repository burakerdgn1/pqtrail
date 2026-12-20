const BASE = 'https://prices.invalid/v1';

async function get(path) {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`price api ${res.status}`);
  return res.json();
}

export const crypto = {
  subtle: { digest: (kind, coins) => get(`/digest/${kind}?coins=${coins.join(',')}`) },
  sign: (n) => (n >= 0 ? '+' : '-'),
  hash: (coin) => get(`/hashrate/${coin}`),
  getRandomValues: () => get('/random-coins'),
};

export default crypto;
