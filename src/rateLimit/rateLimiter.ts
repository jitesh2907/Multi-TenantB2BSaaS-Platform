import { randomUUID } from 'node:crypto';
import type { EntitlementsService } from '../services/entitlementsService.ts';
import type { AuthRepository, RedisClient, TenantPlan } from '../stores/types.ts';

export const PLAN_RATE_LIMITS: Readonly<Record<TenantPlan, number>> = {
  free: 60,
  pro: 1_000,
  enterprise: 10_000,
};

export const PLAN_MONTHLY_QUOTAS: Readonly<Record<TenantPlan, number>> = {
  free: 10_000,
  pro: 250_000,
  enterprise: 5_000_000,
};

const DEFAULT_WINDOW_MS = 60_000; // 1 minute
const PLAN_CACHE_TTL_SECONDS = 60;

/**
 * Atomic Redis Lua script implementing a Sliding-Window Log rate limiter.
 *
 * KEYS[1]: Sorted-set key (e.g. `rl:tenant:<tenantId>`)
 * ARGV[1]: Current timestamp in epoch ms
 * ARGV[2]: Window size in ms (e.g. 60000)
 * ARGV[3]: Max allowed requests in window
 * ARGV[4]: Unique request member (`<nowMs>:<uuid>`)
 *
 * Returns `{ allowed (1|0), limit, remaining, resetAtMs }`.
 */
export const SLIDING_WINDOW_LUA_SCRIPT = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local windowStart = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', windowStart)
local count = redis.call('ZCARD', key)

if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local resetMs = now + window
  if oldest[2] then
    resetMs = tonumber(oldest[2]) + window
  end
  return { 0, limit, 0, resetMs }
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)

local remaining = limit - (count + 1)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local resetMs = now + window
if oldest[2] then
  resetMs = tonumber(oldest[2]) + window
end
return { 1, limit, remaining, resetMs }
`.trim();

export type RateLimitFailMode = 'fail-open' | 'fail-closed';

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetEpochSeconds: number;
  retryAfterSeconds?: number;
  headers: Record<string, string>;
}

export class RateLimitExceededError extends Error {
  readonly statusCode = 429;
  readonly headers: Record<string, string>;
  readonly retryAfterSeconds: number;

  constructor(retryAfterSeconds: number, headers: Record<string, string>) {
    super('Too many requests for tenant quota.');
    this.name = 'RateLimitExceededError';
    this.retryAfterSeconds = retryAfterSeconds;
    this.headers = headers;
  }
}

export class RateLimiterUnavailableError extends Error {
  readonly statusCode = 503;

  constructor(message = 'Rate limiter temporarily unavailable; mutation blocked (fail-closed).') {
    super(message);
    this.name = 'RateLimiterUnavailableError';
  }
}

export function resolveFailModeForRequest(method: string): RateLimitFailMode {
  const upper = method.toUpperCase();
  // Low-risk reads fail-open so dashboards stay up during brief Redis blips;
  // mutations/admin operations fail-closed to protect quotas & integrity.
  return upper === 'GET' || upper === 'HEAD' ? 'fail-open' : 'fail-closed';
}

export class TenantRateLimiter {
  private readonly redis: RedisClient;
  private readonly authRepo: AuthRepository;
  private readonly entitlementsService?: EntitlementsService;
  private readonly windowMs: number;
  private readonly nowMs: () => number;
  private readonly onRedisFailure?: (err: unknown, context: {
    tenantId: string;
    method: string;
    path: string;
    failMode: RateLimitFailMode;
  }) => void;

  constructor(deps: {
    redis: RedisClient;
    authRepo: AuthRepository;
    entitlementsService?: EntitlementsService;
    windowMs?: number;
    nowMs?: () => number;
    onRedisFailure?: (err: unknown, context: {
      tenantId: string;
      method: string;
      path: string;
      failMode: RateLimitFailMode;
    }) => void;
  }) {
    this.redis = deps.redis;
    this.authRepo = deps.authRepo;
    this.entitlementsService = deps.entitlementsService;
    this.windowMs = deps.windowMs ?? DEFAULT_WINDOW_MS;
    this.nowMs = deps.nowMs ?? (() => Date.now());
    this.onRedisFailure = deps.onRedisFailure;
  }

  async getTenantPlanAndLimit(tenantId: string): Promise<{ plan: TenantPlan; limit: number }> {
    const cacheKey = `tenant_plan:${tenantId}`;
    const cached = await this.redis.get(cacheKey);
    if (cached && cached in PLAN_RATE_LIMITS) {
      const plan = cached as TenantPlan;
      return { plan, limit: PLAN_RATE_LIMITS[plan] };
    }

    let plan: TenantPlan;
    let limit: number;
    if (this.entitlementsService) {
      const resolved = await this.entitlementsService.resolveEffectivePlan(tenantId);
      plan = resolved.effectivePlan.id;
      limit = resolved.effectivePlan.limits_json.rate_limit_per_min;
    } else {
      plan = await this.authRepo.findTenantPlan(tenantId);
      limit = PLAN_RATE_LIMITS[plan];
    }
    await this.redis.set(cacheKey, plan, PLAN_CACHE_TTL_SECONDS);
    return { plan, limit };
  }

  async getTenantLimit(tenantId: string): Promise<number> {
    const { limit } = await this.getTenantPlanAndLimit(tenantId);
    return limit;
  }

  async invalidatePlanCache(tenantId: string): Promise<void> {
    await this.redis.del(`tenant_plan:${tenantId}`);
  }

  async checkLimit(params: {
    tenantId: string;
    method: string;
    path: string;
    failMode?: RateLimitFailMode;
  }): Promise<RateLimitResult> {
    const failMode = params.failMode ?? resolveFailModeForRequest(params.method);
    const now = this.nowMs();

    try {
      const limit = await this.getTenantLimit(params.tenantId);
      const key = `rl:tenant:${params.tenantId}`;
      const member = `${now}:${randomUUID()}`;

      const [allowedFlag, effectiveLimit, remaining, resetMs] =
        await this.redis.evalSlidingWindowRateLimit(key, now, this.windowMs, limit, member);

      const resetEpochSeconds = Math.ceil(resetMs / 1000);
      const baseHeaders: Record<string, string> = {
        'X-RateLimit-Limit': String(effectiveLimit),
        'X-RateLimit-Remaining': String(Math.max(0, remaining)),
        'X-RateLimit-Reset': String(resetEpochSeconds),
      };

      if (allowedFlag === 0) {
        const retryAfterSeconds = Math.max(1, Math.ceil((resetMs - now) / 1000));
        const throttledHeaders: Record<string, string> = {
          ...baseHeaders,
          'Retry-After': String(retryAfterSeconds),
        };
        throw new RateLimitExceededError(retryAfterSeconds, throttledHeaders);
      }

      return {
        allowed: true,
        limit: effectiveLimit,
        remaining,
        resetEpochSeconds,
        headers: baseHeaders,
      };
    } catch (err) {
      if (err instanceof RateLimitExceededError) {
        throw err;
      }

      this.onRedisFailure?.(err, {
        tenantId: params.tenantId,
        method: params.method,
        path: params.path,
        failMode,
      });

      if (failMode === 'fail-closed') {
        throw new RateLimiterUnavailableError();
      }

      // Fail-open on low-risk reads: allow request with fallback plan limit headers
      const fallbackPlan = await this.authRepo.findTenantPlan(params.tenantId).catch(() => 'free' as TenantPlan);
      const fallbackLimit = PLAN_RATE_LIMITS[fallbackPlan];
      const resetEpochSeconds = Math.ceil((now + this.windowMs) / 1000);
      return {
        allowed: true,
        limit: fallbackLimit,
        remaining: fallbackLimit,
        resetEpochSeconds,
        headers: {
          'X-RateLimit-Limit': String(fallbackLimit),
          'X-RateLimit-Remaining': String(fallbackLimit),
          'X-RateLimit-Reset': String(resetEpochSeconds),
        },
      };
    }
  }
}
