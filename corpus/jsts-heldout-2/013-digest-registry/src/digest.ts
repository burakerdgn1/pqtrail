import { createHash, hash, getHashes } from 'node:crypto';
import { registry, Profile } from './registry';

export const strong = (v: string) => createHash(registry.strong).update(v).digest('hex');

export const modern = (v: string) => hash(registry.modern, v);

export const chosen = (v: string, profile: Profile) => createHash(registry[profile]).update(v).digest('hex');

export const supported = () => getHashes().filter((h) => h.startsWith('sha'));
