export const registry = {
  strong: 'sha512',
  modern: 'sha3-256',
} as const;

export type Profile = keyof typeof registry;
