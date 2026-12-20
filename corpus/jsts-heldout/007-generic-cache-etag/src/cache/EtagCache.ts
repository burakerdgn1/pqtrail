import { createHash, type Hash } from 'crypto';

export interface CacheEntry<T> {
  etag: string;
  value: T;
  storedAt: number;
}

export abstract class BaseCache<K extends string, V> {
  protected readonly entries = new Map<K, CacheEntry<V>>();

  abstract fingerprint(value: V): string;

  set(key: K, value: V): CacheEntry<V> {
    const entry = { etag: this.fingerprint(value), value, storedAt: Date.now() };
    this.entries.set(key, entry);
    return entry;
  }

  get(key: K): V | undefined {
    return this.entries.get(key)?.value;
  }
}

export class EtagCache<V extends object> extends BaseCache<string, V> {
  private readonly algorithm = 'sha1';

  fingerprint(value: V): string {
    const hash: Hash = createHash(this.algorithm);
    hash.update(JSON.stringify(value));
    return `W/"${hash.digest('base64url').slice(0, 27)}"`;
  }
}
