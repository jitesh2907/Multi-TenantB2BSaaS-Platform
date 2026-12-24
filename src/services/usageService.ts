import type { MembershipRole } from '../auth/jwt.ts';
import { requirePermission } from '../auth/rbac.ts';
import {
  formatUsageRedisKey,
  parseUsageRedisKey,
  USAGE_PENDING_KEYS_SET,
} from '../metering/usageMeter.ts';
import { PLAN_MONTHLY_QUOTAS, PLAN_RATE_LIMITS } from '../rateLimit/rateLimiter.ts';
import type {
  AuthRepository,
  RedisClient,
  TenantPlan,
  UsageRecord,
  UsageRepository,
} from '../stores/types.ts';
import { AuthError } from './authService.ts';

export type UsageRange = '24h' | '7d' | '30d';

const RANGE_MS: Readonly<Record<UsageRange, number>> = {
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

export interface UsageSeriesBucket {
  period_start: string;
  api_requests: number;
  rate_limited_requests: number;
  projects_created: number;
  metrics: Record<string, number>;
}

export interface UsageSummaryResponse {
  tenant_id: string;
  range: UsageRange | 'custom';
  from: string;
  to: string;
  plan: TenantPlan;
  quota: {
    rate_limit_per_minute: number;
    monthly_limit: number;
    current_month_requests: number;
    range_total_requests: number;
    range_throttled_requests: number;
    projects_created: number;
  };
  series: UsageSeriesBucket[];
  usage: UsageRecord[];
}

export class UsageService {
  private readonly usageRepo: UsageRepository;
  private readonly authRepo: AuthRepository;
  private readonly redis: RedisClient;
  private readonly nowMs: () => number;

  constructor(deps: {
    usageRepo: UsageRepository;
    authRepo: AuthRepository;
    redis: RedisClient;
    nowMs?: () => number;
  }) {
    this.usageRepo = deps.usageRepo;
    this.authRepo = deps.authRepo;
    this.redis = deps.redis;
    this.nowMs = deps.nowMs ?? (() => Date.now());
  }

  private async mergeDurableAndLiveUsage(
    tenantId: string,
    fromDate: Date,
    toDate: Date,
    metricFilter?: string,
  ): Promise<UsageRecord[]> {
    const now = this.nowMs();
    const [durableRecords, pendingKeys] = await Promise.all([
      this.usageRepo.listUsage(tenantId, {
        metric: metricFilter,
        from: fromDate,
        to: toDate,
      }),
      this.redis.sMembers(USAGE_PENDING_KEYS_SET).catch(() => [] as string[]),
    ]);

    const merged = new Map<string, UsageRecord>();
    for (const rec of durableRecords) {
      const k = `${rec.metric}|${rec.period_start.toISOString()}`;
      merged.set(k, { ...rec });
    }

    const candidateKeys = new Set<string>(
      pendingKeys.filter((k) => k.startsWith(`usage:${tenantId}:`)),
    );
    candidateKeys.add(formatUsageRedisKey(tenantId, now));

    for (const key of candidateKeys) {
      const parsed = parseUsageRedisKey(key);
      if (!parsed || parsed.tenantId !== tenantId) continue;
      if (parsed.periodStart < fromDate || parsed.periodStart > toDate) continue;

      const liveCounts = await this.readRedisHashReadOnly(key);
      for (const [metric, delta] of Object.entries(liveCounts)) {
        if (metricFilter && metric !== metricFilter) continue;
        if (delta <= 0) continue;

        const mapKey = `${metric}|${parsed.periodStart.toISOString()}`;
        const existing = merged.get(mapKey);
        if (existing) {
          existing.count += delta;
        } else {
          merged.set(mapKey, {
            id: `live-${mapKey}`,
            tenant_id: tenantId,
            metric,
            count: delta,
            period_start: parsed.periodStart,
            updated_at: new Date(now),
          });
        }
      }
    }

    return Array.from(merged.values()).sort(
      (a, b) => b.period_start.getTime() - a.period_start.getTime(),
    );
  }

  async getUsageSummary(
    actorRole: MembershipRole,
    tenantId: string,
    query: {
      range?: string;
      metric?: string;
      from?: string;
      to?: string;
    },
  ): Promise<UsageSummaryResponse> {
    requirePermission(actorRole, 'projects:read');

    const now = this.nowMs();
    let rangeLabel: UsageRange | 'custom' = '24h';
    let fromDate: Date;
    let toDate: Date = new Date(now);

    if (query.from || query.to) {
      rangeLabel = 'custom';
      fromDate = query.from ? new Date(query.from) : new Date(now - RANGE_MS['24h']);
      toDate = query.to ? new Date(query.to) : new Date(now);
      if (Number.isNaN(fromDate.getTime()) || Number.isNaN(toDate.getTime())) {
        throw new AuthError(400, 'from and to must be valid ISO-8601 dates.');
      }
    } else {
      const requestedRange = (query.range ?? '24h').toLowerCase();
      if (requestedRange !== '24h' && requestedRange !== '7d' && requestedRange !== '30d') {
        throw new AuthError(400, "range must be one of '24h', '7d', or '30d'.");
      }
      rangeLabel = requestedRange;
      fromDate = new Date(now - RANGE_MS[requestedRange]);
    }

    const [plan, usageList, currentMonthRequests] = await Promise.all([
      this.authRepo.findTenantPlan(tenantId),
      this.mergeDurableAndLiveUsage(tenantId, fromDate, toDate, query.metric),
      this.getCurrentMonthRequests(tenantId),
    ]);

    const seriesByHour = new Map<string, UsageSeriesBucket>();
    let rangeTotalRequests = 0;
    let rangeThrottledRequests = 0;
    let projectsCreated = 0;

    for (const rec of usageList) {
      const iso = rec.period_start.toISOString();
      let bucket = seriesByHour.get(iso);
      if (!bucket) {
        bucket = {
          period_start: iso,
          api_requests: 0,
          rate_limited_requests: 0,
          projects_created: 0,
          metrics: {},
        };
        seriesByHour.set(iso, bucket);
      }
      bucket.metrics[rec.metric] = (bucket.metrics[rec.metric] ?? 0) + rec.count;
      if (rec.metric === 'api_requests') {
        bucket.api_requests += rec.count;
        rangeTotalRequests += rec.count;
      } else if (rec.metric === 'rate_limited_requests') {
        bucket.rate_limited_requests += rec.count;
        rangeThrottledRequests += rec.count;
      } else if (rec.metric === 'projects_created') {
        bucket.projects_created += rec.count;
        projectsCreated += rec.count;
      }
    }

    const series = Array.from(seriesByHour.values()).sort((a, b) =>
      a.period_start.localeCompare(b.period_start),
    );

    return {
      tenant_id: tenantId,
      range: rangeLabel,
      from: fromDate.toISOString(),
      to: toDate.toISOString(),
      plan,
      quota: {
        rate_limit_per_minute: PLAN_RATE_LIMITS[plan],
        monthly_limit: PLAN_MONTHLY_QUOTAS[plan],
        current_month_requests: currentMonthRequests,
        range_total_requests: rangeTotalRequests,
        range_throttled_requests: rangeThrottledRequests,
        projects_created: projectsCreated,
      },
      series,
      usage: usageList,
    };
  }

  async getCurrentMonthRequests(tenantId: string): Promise<number> {
    const now = this.nowMs();
    const dNow = new Date(now);
    const monthStart = new Date(Date.UTC(dNow.getUTCFullYear(), dNow.getUTCMonth(), 1, 0, 0, 0, 0));
    const monthUsage = await this.mergeDurableAndLiveUsage(
      tenantId,
      monthStart,
      dNow,
      'api_requests',
    );
    return monthUsage.reduce((sum, r) => sum + r.count, 0);
  }

  private async readRedisHashReadOnly(key: string): Promise<Record<string, number>> {
    const maybeInMemory = this.redis as unknown as {
      hashes?: Map<string, Map<string, number>>;
      hGetAll?: (k: string) => Promise<Record<string, string>>;
    };
    if (typeof maybeInMemory.hGetAll === 'function') {
      const raw = await maybeInMemory.hGetAll(key);
      const out: Record<string, number> = {};
      for (const [f, v] of Object.entries(raw)) {
        const n = Number(v);
        if (Number.isFinite(n)) out[f] = n;
      }
      return out;
    }
    if (maybeInMemory.hashes instanceof Map) {
      const h = maybeInMemory.hashes.get(key);
      if (!h) return {};
      const out: Record<string, number> = {};
      for (const [f, v] of h.entries()) out[f] = v;
      return out;
    }
    return {};
  }
}
