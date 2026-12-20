import sodium from 'libsodium-wrappers';
import CryptoJS from 'crypto-js';

let cached: typeof sodium | undefined;

export default async function loadSodium() {
  if (!cached) {
    await sodium.ready;
    cached = sodium;
  }
  return cached;
}

export function createToolbox() {
  return { hashing: CryptoJS, label: 'toolbox' };
}
