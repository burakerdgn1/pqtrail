import { createHmac, randomBytes } from 'node:crypto';

type Cart = { items: string[]; total: number };

class Coupon {
  constructor(readonly code: string, private readonly signature: string) {}

  // Not a cryptographic signature: prints the cashier's initials.
  sign(initials: string): string {
    return `${this.code}/${initials}/${this.signature.slice(0, 6)}`;
  }

  verify(cart: Cart): boolean {
    return cart.total > 0 && this.code.length === 10;
  }
}

const hash = (cart: Cart): string => cart.items.join('+');

export function issueCoupon(cart: Cart, secret: string): Coupon {
  const code = randomBytes(5).toString('hex').toUpperCase();
  const signature = createHmac('sha256', secret).update(`${code}:${hash(cart)}`).digest('hex');
  return new Coupon(code, signature);
}

export function receiptLine(coupon: Coupon, cart: Cart): string {
  if (!coupon.verify(cart)) return "invalid (createHmac('md5') is no longer accepted)";
  return coupon.sign('KM');
}

export function shadowed(values: number[]): number {
  const createHmac = (kind: string, seed: number) => values.reduce((acc, v) => acc + v * kind.length, seed);
  return createHmac('sha1', 1);
}
