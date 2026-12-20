import type { Hasher } from '../security/Hasher';

export class UserService {
  constructor(private readonly hasher: Hasher, private readonly store: Map<string, string>) {}

  async register(email: string, password: string): Promise<void> {
    this.store.set(email, await this.hasher.hash(password));
  }

  async login(email: string, password: string): Promise<boolean> {
    const stored = this.store.get(email);
    return stored !== undefined && this.hasher.compare(password, stored);
  }
}
