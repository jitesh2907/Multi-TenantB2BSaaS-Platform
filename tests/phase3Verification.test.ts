import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { UsageFlushWorker, UsageMeter } from '../src/metering/usageMeter.ts';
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
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

async function createPhase3VerificationHarness() {
  let currentMs = Date.UTC(2026, 11, 24, 15, 0, 0);
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'p3-verify-secret-at-least-32-characters-long',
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
    usageRepo,
    redis,
    flushWorker,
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

test('Phase 3 verification: read-only API key (200/403), revoke (401), 70-req burst (429 + Retry-After), and scheduled flush cycle', async (t) => {
  const h = await createPhase3VerificationHarness();
  t.after(() => h.close());

  // Register Tenant 1 and Tenant 2
  const reg1 = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 't1@p3verify.io',
      password: 'Password#2026',
      full_name: 'Tenant One',
      tenant_name: 'Tenant One Org',
      tenant_slug: 'tenant-one-org',
    }),
  });
  const t1 = (await reg1.json()) as { access_token: string; active_tenant: { id: string } };

  const reg2 = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 't2@p3verify.io',
      password: 'Password#2026',
      full_name: 'Tenant Two',
      tenant_name: 'Tenant Two Org',
      tenant_slug: 'tenant-two-org',
    }),
  });
  const t2 = (await reg2.json()) as { access_token: string; active_tenant: { id: string } };

  // 1. Create read-only API key (projects:read)
  const createKeyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${t1.access_token}` },
    body: JSON.stringify({ name: 'Read Only Verify', scopes: ['projects:read'] }),
  });
  assert.equal(createKeyRes.status, 201);
  const { api_key: createdKey, plaintext_key: readOnlyKey } = (await createKeyRes.json()) as {
    api_key: { id: string };
    plaintext_key: string;
  };

  // GET /projects -> 200; POST /projects -> 403
  assert.equal(
    (await fetch(`${h.baseUrl}/projects`, { headers: { Authorization: `Bearer ${readOnlyKey}` } }))
      .status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${readOnlyKey}` },
        body: JSON.stringify({ name: 'Blocked Write' }),
      })
    ).status,
    403,
  );

  // 2. Revoke the key, then immediately replay GET /projects -> 401 Unauthorized
  const revokeRes = await fetch(`${h.baseUrl}/api-keys/${createdKey.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${t1.access_token}` },
  });
  assert.equal(revokeRes.status, 200);

  const replayRevoked = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${readOnlyKey}` },
  });
  assert.equal(replayRevoked.status, 401);

  // 3. Advance 61s to start a clean 60 req/min window, then fire a 70-request burst on Tenant 1
  //    Requests 1..60 -> 200; Requests 61..70 -> 429 with Retry-After & X-RateLimit-* headers
  h.advanceMs(61_000);
  const statuses: number[] = [];
  for (let i = 1; i <= 70; i += 1) {
    const res = await fetch(`${h.baseUrl}/projects`, {
      headers: { Authorization: `Bearer ${t1.access_token}` },
    });
    statuses.push(res.status);
    assert.equal(res.headers.get('x-ratelimit-limit'), '60');
    assert.ok(res.headers.get('x-ratelimit-reset'));

    if (i <= 60) {
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-ratelimit-remaining'), String(60 - i));
      assert.equal(res.headers.get('retry-after'), null);
    } else {
      assert.equal(res.status, 429);
      assert.equal(res.headers.get('x-ratelimit-remaining'), '0');
      assert.ok(Number(res.headers.get('retry-after')) >= 1);
    }
  }
  assert.equal(statuses.filter((s) => s === 200).length, 60);
  assert.equal(statuses.filter((s) => s === 429).length, 10);

  // Second tenant remains completely unaffected (200 OK with 59 remaining)
  const t2Res = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${t2.access_token}` },
  });
  assert.equal(t2Res.status, 200);
  assert.equal(t2Res.headers.get('x-ratelimit-remaining'), '59');

  // 4. Run a scheduled background flush cycle (timer-driven) and verify durable usage_records + dashboard chart
  h.flushWorker.start(20);
  await sleep(60);
  await h.flushWorker.stop();

  // Verify usage_records persisted cleanly for both tenants
  const t1ApiReq = h.usageRepo.records.find(
    (r) => r.tenant_id === t1.active_tenant.id && r.metric === 'api_requests',
  );
  const t1Throttled = h.usageRepo.records.find(
    (r) => r.tenant_id === t1.active_tenant.id && r.metric === 'rate_limited_requests',
  );
  const t2ApiReq = h.usageRepo.records.find(
    (r) => r.tenant_id === t2.active_tenant.id && r.metric === 'api_requests',
  );

  // Tenant 1: POST /api-keys + GET /projects (key) + DELETE /api-keys + 60 burst GETs = 63 successful API requests, 10 throttled (429)
  assert.equal(t1ApiReq?.count, 63);
  assert.equal(t1Throttled?.count, 10);
  assert.equal(t2ApiReq?.count, 1);

  // Advance 61s to read dashboard GET /usage for Tenant 1
  h.advanceMs(61_000);
  const dashboardRes = await fetch(`${h.baseUrl}/usage?range=24h`, {
    headers: { Authorization: `Bearer ${t1.access_token}` },
  });
  assert.equal(dashboardRes.status, 200);
  const dashboard = (await dashboardRes.json()) as {
    quota: {
      current_month_requests: number;
      range_total_requests: number;
      range_throttled_requests: number;
    };
    series: Array<{ api_requests: number; rate_limited_requests: number }>;
  };
  assert.equal(dashboard.quota.range_total_requests, 63);
  assert.equal(dashboard.quota.range_throttled_requests, 10);
  assert.equal(dashboard.series[0].api_requests, 63);
  assert.equal(dashboard.series[0].rate_limited_requests, 10);
});
