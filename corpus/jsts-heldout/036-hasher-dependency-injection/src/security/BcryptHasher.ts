import { compare as bcryptCompare, hash as bcryptHash } from 'bcryptjs';
import type { Hasher } from './Hasher';

export class BcryptHasher implements Hasher {
  constructor(private readonly rounds = 10) {}

  hash(plain: string): Promise<string> {
    return bcryptHash(plain, this.rounds);
  }

  compare(plain: string, hashed: string): Promise<boolean> {
    return bcryptCompare(plain, hashed);
  }
}
