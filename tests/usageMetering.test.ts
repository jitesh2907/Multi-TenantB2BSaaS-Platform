import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import {
  DRAIN_HASH_LUA_SCRIPT,
  formatUsageRedisKey,
  parseUsageRedisKey,
  USAGE_PENDING_KEYS_SET,
  UsageFlushWorker,
  UsageMeter,
} from '../src/metering/usageMeter.ts';
import { TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import { UsageService } from '../src/services/usageService.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
  InMemoryUsageRepository,
} from '../src/stores/inMemoryStores.ts';
import { PostgresUsageRepository } from '../src/stores/postgresRepositories.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { DbClient, DbPool } from '../src/stores/types.ts';

async function createMeteringHarness() {
  // 2026-12-24T10:15:00.000Z
  let currentMs = Date.UTC(2026, 11, 24, 10, 15, 0, 0);
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'usage-metering-test-secret-at-least-32-chars',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const authRepo = new InMemoryAuthRepository();
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo, nowMs);
  const auditRepo = new InMemoryAuditLogRepository(nowMs);
  const apiKeyRepo = new InMemoryApiKeyRepository(authRepo, nowMs);
  const usageRepo = new InMemoryUsageRepository(nowMs);
  const redis = new InMemoryRedisClient(nowMs);
  const sessionStore = new RedisSessionStore(redis, config.refreshTokenTtlSeconds);
  const auditService = new AuditService(auditRepo);
  const authService = new AuthService({
    authRepo,
    sessionStore,
    config,
    argon2Options: { memory: 4096, passes: 1, parallelism: 1 },
    nowSeconds,
  });
  const tenantService = new TenantService({ authRepo, sessionStore, config, nowSeconds });
  const memberService = new MemberService({ authRepo, sessionStore, auditService, config, nowSeconds });
  const invitationService = new InvitationService({
    invitationRepo,
    authRepo,
    sessionStore,
    auditService,
    mailer: { async sendInvite() {} },
    config,
    nowMs,
  });
  const apiKeyService = new ApiKeyService({ apiKeyRepo, redis, auditService, nowMs });
  const rateLimiter = new TenantRateLimiter({ redis, authRepo, nowMs });
  const usageMeter = new UsageMeter({ redis, nowMs });
  const usageService = new UsageService({ usageRepo, authRepo, redis, nowMs });
  const flushWorker = new UsageFlushWorker({ redis, usageRepo });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
      apiKeyService,
      rateLimiter,
      usageMeter,
      usageRepo,
      usageService,
      projectRepo,
      config,
      nowSeconds,
    }),
  );

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    redis,
    usageRepo,
    flushWorker,
    nowMs,
    advanceMs: (delta: number) => {
      currentMs += delta;
    },
    close: async () => {
      await flushWorker.stop();
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      );
    },
  };
}

test('Usage key formatting/parsing and atomic Lua drain script', () => {
  assert.match(DRAIN_HASH_LUA_SCRIPT, /HGETALL/);
  assert.match(DRAIN_HASH_LUA_SCRIPT, /DEL/);
  assert.match(DRAIN_HASH_LUA_SCRIPT, /SREM/);

  const key = formatUsageRedisKey('tenant-123', Date.UTC(2026, 11, 24, 9, 45, 0));
  assert.equal(key, 'usage:tenant-123:2026-12-24-09');

  const parsed = parseUsageRedisKey(key);
  assert.ok(parsed);
  assert.equal(parsed.tenantId, 'tenant-123');
  assert.equal(parsed.periodStart.toISOString(), '2026-12-24T09:00:00.000Z');
});

test('Hot path writes only to Redis hash counters; background flush worker upserts hourly buckets without duplicates', async (t) => {
  const h = await createMeteringHarness();
  t.after(() => h.close());

  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'meter@usage.io',
      password: 'Password#2026',
      full_name: 'Meter Owner',
      tenant_name: 'Meter Org',
      tenant_slug: 'meter-org',
    }),
  });
  const owner = (await reg.json()) as { access_token: string; active_tenant: { id: string } };
  const tenantId = owner.active_tenant.id;

  // 3 successful API calls (2 GETs + 1 POST /projects) + 1 failed 404 call
  await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ name: 'Metered Project' }),
  });
  const notFound = await fetch(
    `${h.baseUrl}/projects/11111111-1111-4111-8111-111111111111`,
    { headers: { Authorization: `Bearer ${owner.access_token}` } },
  );
  assert.equal(notFound.status, 404);

  // Hot path added zero DB rows before flush
  assert.equal(h.usageRepo.records.length, 0);

  const hour1Key = formatUsageRedisKey(tenantId, h.nowMs());
  const pendingHash = h.redis.hashes.get(hour1Key);
  assert.ok(pendingHash);
  assert.equal(pendingHash.get('api_requests'), 3);
  assert.equal(pendingHash.get('projects_created'), 1);

  // Flush 1: drains Redis hash and upserts into usage_records
  const flush1 = await h.flushWorker.flushOnce();
  assert.equal(flush1.flushedBuckets, 1);
  assert.equal(flush1.upsertedRows, 2);
  assert.equal(h.redis.hashes.has(hour1Key), false);
  assert.equal((await h.redis.sMembers(USAGE_PENDING_KEYS_SET)).length, 0);

  // More traffic in the SAME hour + Flush 2 -> updates existing rows (no duplicates!)
  await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  await h.flushWorker.flushOnce();

  assert.equal(h.usageRepo.records.length, 2);
  const apiReqRow = h.usageRepo.records.find((r) => r.metric === 'api_requests')!;
  const projCreatedRow = h.usageRepo.records.find((r) => r.metric === 'projects_created')!;
  assert.equal(apiReqRow.count, 4);
  assert.equal(projCreatedRow.count, 1);

  // Advance 1 hour (and refresh token) -> new hour bucket created cleanly
  h.advanceMs(60 * 60 * 1000);
  const refreshCookie = reg.headers.get('set-cookie')?.split(';')[0] ?? '';
  const refRes = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: refreshCookie },
  });
  const refreshed = (await refRes.json()) as { access_token: string };

  await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${refreshed.access_token}` },
  });
  await h.flushWorker.flushOnce();

  // Query durable usage via GET /usage with 24h / 7d / 30d filters & quota consumption
  const usageRes = await fetch(`${h.baseUrl}/usage?range=24h&metric=api_requests`, {
    headers: { Authorization: `Bearer ${refreshed.access_token}` },
  });
  assert.equal(usageRes.status, 200);
  const usageJson = (await usageRes.json()) as {
    range: string;
    plan: string;
    quota: {
      rate_limit_per_minute: number;
      current_minute_used: number;
      current_minute_remaining: number;
      range_total_requests: number;
    };
    series: Array<{ period_start: string; api_requests: number }>;
    usage: Array<{ metric: string; count: number; period_start: string }>;
  };
  assert.equal(usageJson.range, '24h');
  assert.equal(usageJson.plan, 'free');
  assert.equal(usageJson.quota.rate_limit_per_minute, 60);
  assert.equal(usageJson.quota.current_minute_used, 2); // GET /projects + GET /usage in current minute
  assert.equal(usageJson.quota.current_minute_remaining, 58);
  assert.equal(usageJson.quota.range_total_requests, 5);
  assert.equal(usageJson.series.length, 2);
  assert.equal(usageJson.usage.length, 2);
  assert.equal(usageJson.usage[0].count, 1); // newer hour (11:00Z)
  assert.equal(usageJson.usage[1].count, 4); // older hour (10:00Z)

  // 7d and 30d filters succeed; invalid range returns 400
  assert.equal(
    (
      await fetch(`${h.baseUrl}/usage?range=7d`, {
        headers: { Authorization: `Bearer ${refreshed.access_token}` },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/usage?range=30d`, {
        headers: { Authorization: `Bearer ${refreshed.access_token}` },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/usage?range=90d`, {
        headers: { Authorization: `Bearer ${refreshed.access_token}` },
      })
    ).status,
    400,
  );
});

test('UsageFlushWorker restores drained counters to Redis if PostgreSQL upsert fails', async () => {
  const redis = new InMemoryRedisClient();
  const usageRepo = new InMemoryUsageRepository();
  const key = 'usage:tenant-recover:2026-12-24-10';

  await redis.hIncrBy(key, 'api_requests', 7, USAGE_PENDING_KEYS_SET);

  let failOnce = true;
  const origUpsert = usageRepo.bulkUpsert.bind(usageRepo);
  usageRepo.bulkUpsert = async (entries) => {
    if (failOnce) {
      failOnce = false;
      throw new Error('Transient PostgreSQL timeout');
    }
    return origUpsert(entries);
  };

  const worker = new UsageFlushWorker({ redis, usageRepo });
  await assert.rejects(() => worker.flushOnce(), /Transient PostgreSQL timeout/);

  // Counts were restored to Redis so nothing was lost
  assert.equal(usageRepo.records.length, 0);
  assert.equal(redis.hashes.get(key)?.get('api_requests'), 7);

  // Retry succeeds
  const res = await worker.flushOnce();
  assert.equal(res.upsertedRows, 1);
  assert.equal(usageRepo.records[0].count, 7);
});

test('PostgresUsageRepository runs bulk UNNEST upsert inside withTenantTransaction', async () => {
  const executed: Array<{ sql: string; params?: unknown[] }> = [];
  const mockClient: DbClient = {
    async query(sql, params) {
      executed.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
      return { rows: [], rowCount: 1 };
    },
    release() {},
  };
  const mockPool: DbPool = {
    async query() {
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return mockClient;
    },
  };

  const repo = new PostgresUsageRepository(mockPool);
  const tenantId = '11111111-1111-4111-8111-111111111111';
  const count = await repo.bulkUpsert([
    {
      tenantId,
      metric: 'api_requests',
      periodStart: new Date('2026-12-24T10:00:00.000Z'),
      count: 42,
    },
  ]);

  assert.equal(count, 1);
  assert.equal(executed[0].sql, 'BEGIN');
  assert.equal(executed[1].sql, 'SELECT set_tenant_context($1::uuid)');
  assert.match(executed[2].sql, /INSERT INTO usage_records .* FROM UNNEST.* ON CONFLICT \(tenant_id, metric, period_start\) DO UPDATE/);
  assert.equal(executed[3].sql, 'COMMIT');
});
