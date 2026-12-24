import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { RedisClient } from './types.ts';

export interface RefreshSessionRecord {
  sessionId: string;
  userId: string;
  activeTenantId: string;
  createdAt: string;
  rotatedAt?: string;
}

export interface IssuedRefreshSession {
  sessionId: string;
  rawToken: string;
  tokenHash: string;
}

export function hashRefreshToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function generateOpaqueRefreshToken(): string {
  return randomBytes(32).toString('base64url');
}

function tokenKey(tokenHash: string): string {
  return `rt:${tokenHash}`;
}

function sessionKey(sessionId: string): string {
  return `session:${sessionId}`;
}

function userSessionsKey(userId: string): string {
  return `user_sessions:${userId}`;
}

export class RedisSessionStore {
  private readonly redis: RedisClient;
  private readonly ttlSeconds: number;

  constructor(redis: RedisClient, ttlSeconds = 604_800) {
    this.redis = redis;
    this.ttlSeconds = ttlSeconds;
  }

  async createSession(userId: string, activeTenantId: string): Promise<IssuedRefreshSession> {
    const sessionId = randomUUID();
    const rawToken = generateOpaqueRefreshToken();
    const tokenHash = hashRefreshToken(rawToken);

    const record: RefreshSessionRecord = {
      sessionId,
      userId,
      activeTenantId,
      createdAt: new Date().toISOString(),
    };

    await this.redis.set(tokenKey(tokenHash), JSON.stringify(record), this.ttlSeconds);
    await this.redis.set(sessionKey(sessionId), tokenHash, this.ttlSeconds);
    await this.redis.sAdd(userSessionsKey(userId), sessionId);

    return { sessionId, rawToken, tokenHash };
  }

  async getSessionByToken(rawToken: string): Promise<RefreshSessionRecord | null> {
    if (!rawToken) {
      return null;
    }

    const tokenHash = hashRefreshToken(rawToken);
    const rawRecord = await this.redis.get(tokenKey(tokenHash));
    if (!rawRecord) {
      return null;
    }

    const record = JSON.parse(rawRecord) as RefreshSessionRecord;
    const activeTokenHash = await this.redis.get(sessionKey(record.sessionId));
    if (!activeTokenHash || activeTokenHash !== tokenHash) {
      return null;
    }

    return record;
  }

  /**
   * Rotates an opaque refresh token in-place for the same `sessionId`.
   * The previous token hash is immediately deleted so replaying an old
   * cookie fails.
   */
  async rotateRefreshToken(
    rawToken: string,
    nextActiveTenantId?: string,
  ): Promise<{ session: RefreshSessionRecord; newRawToken: string } | null> {
    const existing = await this.getSessionByToken(rawToken);
    if (!existing) {
      return null;
    }

    const oldHash = hashRefreshToken(rawToken);
    const newRawToken = generateOpaqueRefreshToken();
    const newHash = hashRefreshToken(newRawToken);

    const updated: RefreshSessionRecord = {
      ...existing,
      activeTenantId: nextActiveTenantId ?? existing.activeTenantId,
      rotatedAt: new Date().toISOString(),
    };

    await this.redis.del(tokenKey(oldHash));
    await this.redis.set(tokenKey(newHash), JSON.stringify(updated), this.ttlSeconds);
    await this.redis.set(sessionKey(existing.sessionId), newHash, this.ttlSeconds);

    return { session: updated, newRawToken };
  }

  async updateSessionTenant(sessionId: string, newTenantId: string): Promise<boolean> {
    const currentTokenHash = await this.redis.get(sessionKey(sessionId));
    if (!currentTokenHash) {
      return false;
    }

    const rawRecord = await this.redis.get(tokenKey(currentTokenHash));
    if (!rawRecord) {
      return false;
    }

    const updated: RefreshSessionRecord = {
      ...(JSON.parse(rawRecord) as RefreshSessionRecord),
      activeTenantId: newTenantId,
    };

    await this.redis.set(tokenKey(currentTokenHash), JSON.stringify(updated), this.ttlSeconds);
    return true;
  }

  async revokeSessionByToken(rawToken: string): Promise<boolean> {
    if (!rawToken) {
      return false;
    }

    const tokenHash = hashRefreshToken(rawToken);
    const rawRecord = await this.redis.get(tokenKey(tokenHash));
    if (!rawRecord) {
      await this.redis.del(tokenKey(tokenHash));
      return false;
    }

    const record = JSON.parse(rawRecord) as RefreshSessionRecord;
    await this.redis.del(tokenKey(tokenHash), sessionKey(record.sessionId));
    await this.redis.sRem(userSessionsKey(record.userId), record.sessionId);
    return true;
  }

  async revokeAllUserSessions(userId: string): Promise<number> {
    const sessionIds = await this.redis.sMembers(userSessionsKey(userId));
    let revoked = 0;

    for (const sid of sessionIds) {
      const tokenHash = await this.redis.get(sessionKey(sid));
      if (tokenHash) {
        await this.redis.del(tokenKey(tokenHash));
      }
      await this.redis.del(sessionKey(sid));
      revoked += 1;
    }

    await this.redis.del(userSessionsKey(userId));
    return revoked;
  }
}
