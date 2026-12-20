import { createHash, randomBytes } from 'node:crypto';

export interface ResetToken {
  token: string;
  stored: string;
}

export const digestToken = (token: string): string => createHash('sha256').update(token).digest('hex');

export function newResetToken(): ResetToken {
  const token = randomBytes(24).toString('hex');
  return { token, stored: digestToken(token) };
}
