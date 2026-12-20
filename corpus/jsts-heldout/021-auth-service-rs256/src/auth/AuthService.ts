import { sign, verify, type JwtPayload } from 'jsonwebtoken';
import { ACCESS_TOKEN_OPTIONS, VERIFY_OPTIONS } from './jwt.config';

export interface Claims extends JwtPayload {
  scope: string[];
}

export class AuthService {
  constructor(private readonly keys: { privatePem: string; publicPem: string }) {}

  issueAccessToken(userId: string, scope: string[]): string {
    return sign({ scope }, this.keys.privatePem, { ...ACCESS_TOKEN_OPTIONS, subject: userId });
  }

  authenticate(header: string | undefined): Claims {
    const token = header?.replace(/^Bearer /, '');
    if (!token) throw new Error('missing token');
    return verify(token, this.keys.publicPem, VERIFY_OPTIONS) as Claims;
  }
}
