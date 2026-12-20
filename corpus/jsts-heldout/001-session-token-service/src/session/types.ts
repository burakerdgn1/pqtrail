export interface SessionRecord {
  userId: string;
  lookup: string;
  expiresAt: Date;
}

export interface SessionRepository {
  insert(record: SessionRecord): Promise<void>;
  findByLookup(lookup: string): Promise<SessionRecord | null>;
}
