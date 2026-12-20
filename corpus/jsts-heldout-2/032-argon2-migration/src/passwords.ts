import argon2 from 'argon2';
import { compareSync } from 'bcryptjs';

export const create = (password: string) => argon2.hash(password);

export async function check(stored: string, password: string) {
  if (stored.startsWith('$2')) {
    return compareSync(password, stored);
  }
  return argon2.verify(stored, password);
}
