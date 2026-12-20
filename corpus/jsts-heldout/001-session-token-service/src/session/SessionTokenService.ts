import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { SessionRepository, SessionRecord } from './types';

export interface SessionTokenOptions {
  ttlSeconds: number;
  now?: () => Date;
}

export class SessionTokenService {
  private static readonly TOKEN_BYTES = 32;
  private static readonly LOOKUP_DIGEST = 'sha256';

  constructor(
    private readonly sessions: SessionRepository,
    private readonly options: SessionTokenOptions,
  ) {}

  async issue(userId: string): Promise<string> {
    const token = randomBytes(SessionTokenService.TOKEN_BYTES).toString('base64url');
    const now = this.options.now?.() ?? new Date();
    await this.sessions.insert({
      userId,
      lookup: this.lookupKey(token),
      expiresAt: new Date(now.getTime() + this.options.ttlSeconds * 1000),
    });
    return token;
  }

  async resolve(token: string): Promise<SessionRecord | null> {
    const lookup = this.lookupKey(token);
    const record = await this.sessions.findByLookup(lookup);
    if (!record || !timingSafeEqual(Buffer.from(record.lookup), Buffer.from(lookup))) {
      return null;
    }
    return record;
  }

  private lookupKey(token: string): string {
    return createHash(SessionTokenService.LOOKUP_DIGEST)
      .update(token, 'utf8')
      .digest('hex');
  }
}
