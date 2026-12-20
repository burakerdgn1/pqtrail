import crypto from './api/crypto.js';

export async function dashboard(coins) {
  const [digest, hashrate, suggestions] = await Promise.all([
    crypto.subtle.digest('weekly', coins),
    crypto.hash('btc'),
    crypto.getRandomValues(),
  ]);
  return {
    digest,
    hashrate,
    suggestions,
    changes: coins.map((coin) => `${crypto.sign(digest[coin])}${Math.abs(digest[coin])}%`),
  };
}

export function ticker(crypto) {
  return crypto.subtle.digest('SHA-256', ['eth']);
}
