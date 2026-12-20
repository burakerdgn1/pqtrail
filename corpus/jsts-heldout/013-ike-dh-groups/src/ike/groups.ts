import { createDiffieHellman, getDiffieHellman, type DiffieHellmanGroup } from 'node:crypto';

export interface Exchange {
  publicValue: Buffer;
  finish(peer: Buffer): Buffer;
}

function wrap(dh: DiffieHellmanGroup): Exchange {
  const publicValue = dh.generateKeys();
  return { publicValue, finish: (peer) => dh.computeSecret(peer) };
}

/** IKEv2 transform id 14. */
export const group14 = (): Exchange => wrap(getDiffieHellman('modp14'));

/** IKEv2 transform id 16, for peers that ask for more. */
export const group16 = (): Exchange => wrap(getDiffieHellman('modp16'));

/** Peers with their own parameters: the prime length is theirs. */
export function customGroup(prime: Buffer, generator: Buffer): Exchange {
  return wrap(createDiffieHellman(prime, generator));
}
