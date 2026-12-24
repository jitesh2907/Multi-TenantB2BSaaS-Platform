import {
  generateApiKey,
  hashApiKey,
  isApiKeyScope,
  maskApiKeyPrefix,
  type ApiKeyEnvironment,
  type ApiKeyScope,
} from '../auth/apiKey.ts';
import type { MembershipRole } from '../auth/jwt.ts';
import {
  hasPermission,
  requirePermission,
  SCOPE_TO_PERMISSION,
} from '../auth/rbac.ts';
import type {
  ApiKeyRecord,
  ApiKeyRepository,
  AuthenticatedApiKey,
  RedisClient,
} from '../stores/types.ts';
import type { AuditService } from './auditService.ts';
import { AuthError, mapRepositoryError } from './authService.ts';
import type { RequestMetadata } from './memberService.ts';

const LAST_USED_DEBOUNCE_SECONDS = 60;
const AUTH_CACHE_TTL_SECONDS = 60;

export type ApiKeyStatus = 'active' | 'revoked' | 'expired';

export interface SanitizedApiKey {
  id: string;
  tenant_id: string;
  created_by: string;
  name: string;
  key_prefix: string;
  masked_key: string;
  scopes: string[];
  status: ApiKeyStatus;
  expires_at: Date | null;
  last_used_at: Date | null;
  revoked_at: Date | null;
  created_at: Date;
}

export function computeApiKeyStatus(
  record: Pick<ApiKeyRecord, 'revoked_at' | 'expires_at'>,
  now: Date = new Date(),
): ApiKeyStatus {
  if (record.revoked_at !== null) {
    return 'revoked';
  }
  if (record.expires_at !== null && record.expires_at <= now) {
    return 'expired';
  }
  return 'active';
}

export function sanitizeApiKey(record: ApiKeyRecord, now: Date = new Date()): SanitizedApiKey {
  return {
    id: record.id,
    tenant_id: record.tenant_id,
    created_by: record.created_by,
    name: record.name,
    key_prefix: record.key_prefix,
    masked_key: maskApiKeyPrefix(record.key_prefix),
    scopes: record.scopes,
    status: computeApiKeyStatus(record, now),
    expires_at: record.expires_at,
    last_used_at: record.last_used_at,
    revoked_at: record.revoked_at,
    created_at: record.created_at,
  };
}

export function apiKeyAuthCacheKey(keyHash: string): string {
  return `api_key_auth:${keyHash}`;
}

export class ApiKeyService {
  private readonly apiKeyRepo: ApiKeyRepository;
  private readonly redis: RedisClient;
  private readonly auditService?: AuditService;
  private readonly nowMs: () => number;

  constructor(deps: {
    apiKeyRepo: ApiKeyRepository;
    redis: RedisClient;
    auditService?: AuditService;
    nowMs?: () => number;
  }) {
    this.apiKeyRepo = deps.apiKeyRepo;
    this.redis = deps.redis;
    this.auditService = deps.auditService;
    this.nowMs = deps.nowMs ?? (() => Date.now());
  }

  async createApiKey(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    name: string;
    scopes: unknown;
    environment?: unknown;
    expiresAt?: string | null;
    requestMeta?: RequestMetadata;
  }): Promise<{ apiKey: SanitizedApiKey; plaintextKey: string }> {
    requirePermission(input.actorRole, 'api_keys:manage');

    if (!input.name || !input.name.trim()) {
      throw new AuthError(400, 'API key name is required.');
    }

    if (!Array.isArray(input.scopes) || input.scopes.length === 0) {
      throw new AuthError(400, 'At least one API key scope is required.');
    }

    const validatedScopes: ApiKeyScope[] = [];
    for (const rawScope of input.scopes) {
      if (!isApiKeyScope(rawScope)) {
        throw new AuthError(400, `Unsupported API key scope: '${String(rawScope)}'.`);
      }
      const mappedPermission = SCOPE_TO_PERMISSION[rawScope];
      if (!hasPermission(input.actorRole, mappedPermission)) {
        throw new AuthError(
          403,
          `Forbidden: role '${input.actorRole}' cannot mint an API key with scope '${rawScope}'.`,
        );
      }
      if (!validatedScopes.includes(rawScope)) {
        validatedScopes.push(rawScope);
      }
    }

    const environment: ApiKeyEnvironment = input.environment === 'test' ? 'test' : 'live';

    let parsedExpiresAt: Date | null = null;
    if (input.expiresAt) {
      parsedExpiresAt = new Date(input.expiresAt);
      if (Number.isNaN(parsedExpiresAt.getTime()) || parsedExpiresAt.getTime() <= this.nowMs()) {
        throw new AuthError(400, 'expires_at must be a valid future ISO-8601 timestamp.');
      }
    }

    const { plaintextKey, keyPrefix, keyHash } = generateApiKey(environment);

    const created = await this.apiKeyRepo.createApiKey({
      tenantId: input.tenantId,
      createdBy: input.actorUserId,
      name: input.name,
      keyPrefix,
      keyHash,
      scopes: validatedScopes,
      expiresAt: parsedExpiresAt,
    });

    if (this.auditService) {
      await this.auditService.record({
        tenantId: input.tenantId,
        actorId: input.actorUserId,
        action: 'api_key.created',
        targetType: 'api_key',
        targetId: created.id,
        metadata: {
          after: {
            name: created.name,
            key_prefix: created.key_prefix,
            scopes: created.scopes,
            expires_at: created.expires_at,
          },
        },
        ipAddress: input.requestMeta?.ipAddress ?? null,
        userAgent: input.requestMeta?.userAgent ?? null,
      });
    }

    return {
      apiKey: sanitizeApiKey(created, new Date(this.nowMs())),
      plaintextKey,
    };
  }

  async listApiKeys(actorRole: MembershipRole, tenantId: string): Promise<SanitizedApiKey[]> {
    requirePermission(actorRole, 'api_keys:manage');
    const keys = await this.apiKeyRepo.listApiKeys(tenantId);
    const now = new Date(this.nowMs());
    return keys.map((k) => sanitizeApiKey(k, now));
  }

  async revokeApiKey(input: {
    actorUserId: string;
    actorRole: MembershipRole;
    tenantId: string;
    apiKeyId: string;
    requestMeta?: RequestMetadata;
  }): Promise<SanitizedApiKey> {
    requirePermission(input.actorRole, 'api_keys:manage');

    try {
      const revoked = await this.apiKeyRepo.revokeApiKey(
        input.tenantId,
        input.apiKeyId,
        new Date(this.nowMs()),
      );
      if (!revoked) {
        throw new AuthError(404, 'API key not found.');
      }

      // Immediately clear cached auth lookup and debounce keys from Redis
      await this.redis.del(
        apiKeyAuthCacheKey(revoked.key_hash),
        `api_key_last_used:${revoked.id}`,
      );

      if (this.auditService) {
        await this.auditService.record({
          tenantId: input.tenantId,
          actorId: input.actorUserId,
          action: 'api_key.revoked',
          targetType: 'api_key',
          targetId: revoked.id,
          metadata: {
            before: { revoked_at: null, key_prefix: revoked.key_prefix },
            after: { revoked_at: revoked.revoked_at },
          },
          ipAddress: input.requestMeta?.ipAddress ?? null,
          userAgent: input.requestMeta?.userAgent ?? null,
        });
      }

      return sanitizeApiKey(revoked, new Date(this.nowMs()));
    } catch (err) {
      const mapped = mapRepositoryError(err);
      if (mapped) {
        throw mapped;
      }
      throw err;
    }
  }

  /**
   * Authenticates a raw API key (`org_live_...` or `org_test_...`), caching
   * active lookups in Redis for 60s (cleared immediately on revoke) and
   * debouncing `last_used_at` updates to at most once per 60s per key.
   */
  async authenticateKey(rawKey: string): Promise<AuthenticatedApiKey> {
    const keyHash = hashApiKey(rawKey.trim());
    const cacheKey = apiKeyAuthCacheKey(keyHash);
    const now = new Date(this.nowMs());

    let auth: AuthenticatedApiKey | null = null;
    const cached = await this.redis.get(cacheKey);
    if (cached) {
      const parsed = JSON.parse(cached) as AuthenticatedApiKey;
      if (!parsed.expires_at || new Date(parsed.expires_at) > now) {
        auth = {
          id: parsed.id,
          tenant_id: parsed.tenant_id,
          created_by: parsed.created_by,
          scopes: parsed.scopes,
          creator_role: parsed.creator_role,
          expires_at: parsed.expires_at ?? null,
        };
      } else {
        await this.redis.del(cacheKey);
      }
    }

    if (!auth) {
      auth = await this.apiKeyRepo.authenticateByHash(keyHash, now);
      if (!auth) {
        throw new AuthError(401, 'Invalid, expired, or revoked API key.');
      }
      let cacheTtl = AUTH_CACHE_TTL_SECONDS;
      if (auth.expires_at) {
        const remainingSec = Math.floor((new Date(auth.expires_at).getTime() - now.getTime()) / 1000);
        if (remainingSec <= 0) {
          throw new AuthError(401, 'Invalid, expired, or revoked API key.');
        }
        cacheTtl = Math.min(cacheTtl, remainingSec);
      }
      await this.redis.set(cacheKey, JSON.stringify(auth), cacheTtl);
    }

    const debounceKey = `api_key_last_used:${auth.id}`;
    const shouldWrite = await this.redis.setIfNotExists(
      debounceKey,
      now.toISOString(),
      LAST_USED_DEBOUNCE_SECONDS,
    );
    if (shouldWrite) {
      await this.apiKeyRepo.touchLastUsed(auth.id, now);
    }

    return auth;
  }
}
