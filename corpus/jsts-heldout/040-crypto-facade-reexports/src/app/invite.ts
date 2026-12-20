import { digestFactory, randomBytes, SignJWT, PLATFORM } from '../platform';

export interface Invite {
  code: string;
  fingerprint: string;
  platform: string;
}

export function createInvite(): Invite {
  const code = randomBytes(9).toString('base64url');
  const fingerprint = digestFactory('sha256').update(code).digest('hex');
  return { code, fingerprint, platform: PLATFORM };
}

export const inviteToken = (invite: Invite, secret: Uint8Array) =>
  new SignJWT({ fp: invite.fingerprint })
    .setProtectedHeader({ alg: 'HS512' })
    .setExpirationTime('3d')
    .sign(secret);
