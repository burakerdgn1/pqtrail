export const OIDC = {
  issuer: 'https://id.invalid',
  jwksPath: '/.well-known/jwks.json',
  signing: { access: 'ES256', logout: 'ES512' },
} as const;
