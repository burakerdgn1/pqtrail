import { theme } from '../theme/tokens';

const { subtle, hash } = theme;

export type Variant = 'SHA-256' | 'MD5' | 'plain';

export function badgeClass(label: string, variant: Variant): string {
  const tone = subtle.digest(variant);
  const strong = theme.strong.digest('SHA-256');
  return [tone, strong, `c${hash(label) % 12}`].join(' ');
}
