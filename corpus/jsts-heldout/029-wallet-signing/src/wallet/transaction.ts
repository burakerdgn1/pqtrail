export interface UnsignedTransaction {
  nonce: number;
  to: string;
  amount: bigint;
}

export const serialize = ({ nonce, to, amount }: UnsignedTransaction): Uint8Array =>
  new TextEncoder().encode([nonce, to, amount.toString(16)].join('|'));
