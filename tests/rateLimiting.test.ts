import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import {
  PLAN_RATE_LIMITS,
  SLIDING_WINDOW_LUA_SCRIPT,
  TenantRateLimiter,
  type RateLimitFailMode,
} from '../src/rateLimit/rateLimiter.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

async function createRateLimitHarness() {
  let currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'rate-limit-test-secret-at-least-32-chars',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const alerts: Array<{ tenantId: string; method: string; path: string; failMode: RateLimitFailMode }> = [];
  const authRepo = new InMemoryAuthRepository();
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo, nowMs);
  const auditRepo = new InMemoryAuditLogRepository(nowMs);
  const apiKeyRepo = new InMemoryApiKeyRepository(authRepo, nowMs);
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
  const rateLimiter = new TenantRateLimiter({
    redis,
    authRepo,
    windowMs: 60_000,
    nowMs,
    onRedisFailure: (_err, ctx) => {
      alerts.push(ctx);
    },
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
      apiKeyService,
      rateLimiter,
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
    authRepo,
    redis,
    rateLimiter,
    alerts,
    advanceMs: (delta: number) => {
      currentMs += delta;
    },
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('SLIDING_WINDOW_LUA_SCRIPT uses atomic ZSET operations', () => {
  assert.match(SLIDING_WINDOW_LUA_SCRIPT, /ZREMRANGEBYSCORE/);
  assert.match(SLIDING_WINDOW_LUA_SCRIPT, /ZCARD/);
  assert.match(SLIDING_WINDOW_LUA_SCRIPT, /ZADD/);
  assert.match(SLIDING_WINDOW_LUA_SCRIPT, /PEXPIRE/);
});

test('Per-tenant sliding window enforces 60 req/min for Free tier, isolates tenants sharing an IP, and sets X-RateLimit-* & Retry-After headers', async (t) => {
  const h = await createRateLimitHarness();
  t.after(() => h.close());

  const regA = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'a@rl.io',
      password: 'Password#2026',
      full_name: 'Tenant A',
      tenant_name: 'Free Org A',
      tenant_slug: 'free-org-a',
    }),
  });
  const tenantA = (await regA.json()) as { access_token: string; active_tenant: { id: string } };

  const regB = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'b@rl.io',
      password: 'Password#2026',
      full_name: 'Tenant B',
      tenant_name: 'Free Org B',
      tenant_slug: 'free-org-b',
    }),
  });
  const tenantB = (await regB.json()) as { access_token: string; active_tenant: { id: string } };

  // Exhaust Tenant A's 60 req/min quota across rotating corporate IPs
  for (let i = 0; i < PLAN_RATE_LIMITS.free; i += 1) {
    const res = await fetch(`${h.baseUrl}/projects`, {
      headers: {
        Authorization: `Bearer ${tenantA.access_token}`,
        'X-Forwarded-For': `198.51.100.${(i % 20) + 1}`,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-ratelimit-limit'), '60');
    assert.equal(res.headers.get('x-ratelimit-remaining'), String(59 - i));
    assert.ok(res.headers.get('x-ratelimit-reset'));
    assert.equal(res.headers.get('retry-after'), null);
  }

  // Request #61 for Tenant A from a brand-new IP -> 429 Too Many Requests + Retry-After
  const throttled = await fetch(`${h.baseUrl}/projects`, {
    headers: {
      Authorization: `Bearer ${tenantA.access_token}`,
      'X-Forwarded-For': '203.0.113.99',
    },
  });
  assert.equal(throttled.status, 429);
  assert.equal(throttled.headers.get('x-ratelimit-limit'), '60');
  assert.equal(throttled.headers.get('x-ratelimit-remaining'), '0');
  assert.ok(Number(throttled.headers.get('retry-after')) >= 1);

  // Tenant B behind the exact same corporate IP is unaffected (59 remaining)
  const resB = await fetch(`${h.baseUrl}/projects`, {
    headers: {
      Authorization: `Bearer ${tenantB.access_token}`,
      'X-Forwarded-For': '203.0.113.99',
    },
  });
  assert.equal(resB.status, 200);
  assert.equal(resB.headers.get('x-ratelimit-limit'), '60');
  assert.equal(resB.headers.get('x-ratelimit-remaining'), '59');

  // Advance clock past 60s window -> Tenant A quota resets
  h.advanceMs(61_000);
  const resAfterReset = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${tenantA.access_token}` },
  });
  assert.equal(resAfterReset.status, 200);
  assert.equal(resAfterReset.headers.get('x-ratelimit-remaining'), '59');
});

test('Tiered plan limits (Free=60, Pro=1000, Enterprise=10000) are cached in Redis for 60s', async (t) => {
  const h = await createRateLimitHarness();
  t.after(() => h.close());

  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'tier@rl.io',
      password: 'Password#2026',
      full_name: 'Tier Owner',
    }),
  });
  const acct = (await reg.json()) as { access_token: string; active_tenant: { id: string } };

  // Starts on Free (60)
  const r1 = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${acct.access_token}` },
  });
  assert.equal(r1.headers.get('x-ratelimit-limit'), '60');

  // Upgrade tenant plan to 'pro' in DB -> cached value (60) still applies for 60s
  await h.authRepo.updateTenantPlan(acct.active_tenant.id, 'pro');
  const rCached = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${acct.access_token}` },
  });
  assert.equal(rCached.headers.get('x-ratelimit-limit'), '60');

  // Advance 61s so Redis plan cache expires -> limit updates to Pro (1000)
  h.advanceMs(61_000);
  const rPro = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${acct.access_token}` },
  });
  assert.equal(rPro.headers.get('x-ratelimit-limit'), '1000');

  // Upgrade to Enterprise & explicitly invalidate cache -> immediate 10000
  await h.authRepo.updateTenantPlan(acct.active_tenant.id, 'enterprise');
  await h.rateLimiter.invalidatePlanCache(acct.active_tenant.id);
  const rEnt = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${acct.access_token}` },
  });
  assert.equal(rEnt.headers.get('x-ratelimit-limit'), '10000');
});

test('Redis outage fails-open on GET reads with alert and fails-closed (503) on mutations', async (t) => {
  const h = await createRateLimitHarness();
  t.after(() => h.close());

  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'outage@rl.io',
      password: 'Password#2026',
      full_name: 'Outage Tester',
    }),
  });
  const acct = (await reg.json()) as { access_token: string; active_tenant: { id: string } };

  // Simulate Redis outage
  h.redis.evalSlidingWindowRateLimit = async () => {
    throw new Error('ECONNREFUSED redis:6379');
  };

  // GET /projects -> fails open (200) and records fail-open alert
  const readRes = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${acct.access_token}` },
  });
  assert.equal(readRes.status, 200);

  // POST /projects -> fails closed (503) and records fail-closed alert
  const writeRes = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${acct.access_token}`,
    },
    body: JSON.stringify({ name: 'Blocked During Redis Outage' }),
  });
  assert.equal(writeRes.status, 503);

  assert.equal(h.alerts.length, 2);
  assert.equal(h.alerts[0].failMode, 'fail-open');
  assert.equal(h.alerts[1].failMode, 'fail-closed');
});
