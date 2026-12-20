import * as crypto from 'node:crypto';
import { digestToken, newResetToken } from '../reset-token';

describe('reset token', () => {
  it("stores the digest, not the token (createHash('sha256'))", () => {
    const { token, stored } = newResetToken();
    expect(stored).toBe(crypto.createHash('sha256').update(token).digest('hex'));
    expect(stored).not.toBe(crypto.createHash('md5').update(token).digest('hex'));
  });

  it('is deterministic', () => {
    expect(digestToken('a')).toEqual(digestToken('a'));
  });
});
