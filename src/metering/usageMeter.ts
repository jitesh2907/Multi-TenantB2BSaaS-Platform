import type { RedisClient, UsageRepository, UsageUpsertEntry } from '../stores/types.ts';

export const USAGE_PENDING_KEYS_SET = 'usage:pending_keys';

/**
 * Atomic Redis Lua script to read and reset a pending usage hash counter
 * in a single step so concurrent `HINCRBY` increments are never lost.
 */
export const DRAIN_HASH_LUA_SCRIPT = `
local key = KEYS[1]
local pendingSet = KEYS[2]
local data = redis.call('HGETALL', key)
if #data == 0 then
  redis.call('SREM', pendingSet, key)
  return {}
end
redis.call('DEL', key)
redis.call('SREM', pendingSet, key)
return data
`.trim();

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Formats an epoch timestamp (ms) as `usage:{tenant_id}:{YYYY-MM-DD-HH}` in UTC.
 */
export function formatUsageRedisKey(tenantId: string, epochMs: number): string {
  const d = new Date(epochMs);
  const bucket = `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}-${pad2(d.getUTCHours())}`;
  return `usage:${tenantId}:${bucket}`;
}

export function parseUsageRedisKey(key: string): { tenantId: string; periodStart: Date } | null {
  const match = /^usage:([^:]+):(\d{4})-(\d{2})-(\d{2})-(\d{2})$/.exec(key);
  if (!match) {
    return null;
  }
  const [, tenantId, year, month, day, hour] = match;
  const periodStart = new Date(
    Date.UTC(Number(year), Number(month) - 1, Number(day), Number(hour), 0, 0, 0),
  );
  if (Number.isNaN(periodStart.getTime())) {
    return null;
  }
  return { tenantId, periodStart };
}

export class UsageMeter {
  private readonly redis: RedisClient;
  private readonly nowMs: () => number;
  private readonly onError?: (err: unknown) => void;

  constructor(deps: {
    redis: RedisClient;
    nowMs?: () => number;
    onError?: (err: unknown) => void;
  }) {
    this.redis = deps.redis;
    this.nowMs = deps.nowMs ?? (() => Date.now());
    this.onError = deps.onError;
  }

  /**
   * Hot-path counter increment: executes only a Redis HINCRBY (+ pending key
   * registration), adding zero PostgreSQL write latency to API requests.
   */
  async increment(tenantId: string, metric: string, count = 1): Promise<void> {
    if (!tenantId || count <= 0) {
      return;
    }
    const key = formatUsageRedisKey(tenantId, this.nowMs());
    try {
      await this.redis.hIncrBy(key, metric, count, USAGE_PENDING_KEYS_SET);
    } catch (err) {
      // Usage telemetry should never break user requests if Redis has a blip
      this.onError?.(err);
    }
  }
}

export class UsageFlushWorker {
  private readonly redis: RedisClient;
  private readonly usageRepo: UsageRepository;
  private readonly onError?: (err: unknown) => void;
  private timer: NodeJS.Timeout | null = null;
  private inFlight: Promise<{ flushedBuckets: number; upsertedRows: number }> | null = null;

  constructor(deps: {
    redis: RedisClient;
    usageRepo: UsageRepository;
    onError?: (err: unknown) => void;
  }) {
    this.redis = deps.redis;
    this.usageRepo = deps.usageRepo;
    this.onError = deps.onError;
  }

  /**
   * Atomically drains all pending Redis usage hashes and bulk-upserts them
   * into PostgreSQL's `usage_records` table. If PostgreSQL fails, drained
   * increments are re-added back into Redis so zero metrics are lost.
   */
  async flushOnce(): Promise<{ flushedBuckets: number; upsertedRows: number }> {
    if (this.inFlight) {
      return this.inFlight;
    }

    const run = (async () => {
      const pendingKeys = await this.redis.sMembers(USAGE_PENDING_KEYS_SET);
      if (pendingKeys.length === 0) {
        return { flushedBuckets: 0, upsertedRows: 0 };
      }

      const drained: Array<{ key: string; entry: UsageUpsertEntry }> = [];
      let flushedBuckets = 0;

      for (const key of pendingKeys) {
        const parsed = parseUsageRedisKey(key);
        const counts = await this.redis.drainHashAtomically(key, USAGE_PENDING_KEYS_SET);
        if (!parsed) {
          continue;
        }
        const fields = Object.entries(counts).filter(([, v]) => Number.isFinite(v) && v > 0);
        if (fields.length === 0) {
          continue;
        }
        flushedBuckets += 1;
        for (const [metric, count] of fields) {
          drained.push({
            key,
            entry: {
              tenantId: parsed.tenantId,
              metric,
              periodStart: parsed.periodStart,
              count,
            },
          });
        }
      }

      if (drained.length === 0) {
        return { flushedBuckets: 0, upsertedRows: 0 };
      }

      try {
        const upsertedRows = await this.usageRepo.bulkUpsert(drained.map((d) => d.entry));
        return { flushedBuckets, upsertedRows };
      } catch (err) {
        // Restore drained counters into Redis so the next flush retries safely
        for (const item of drained) {
          await this.redis
            .hIncrBy(item.key, item.entry.metric, item.entry.count, USAGE_PENDING_KEYS_SET)
            .catch(() => {});
        }
        throw err;
      }
    })().finally(() => {
      this.inFlight = null;
    });

    this.inFlight = run;
    return run;
  }

  start(intervalMs = 60_000): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      this.flushOnce().catch((err) => this.onError?.(err));
    }, intervalMs);
    this.timer.unref();
  }

  async stop(): Promise<void> {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.inFlight) {
      await this.inFlight.catch(() => {});
    }
  }
}
