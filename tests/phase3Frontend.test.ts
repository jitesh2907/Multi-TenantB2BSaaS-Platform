import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { UsageFlushWorker, UsageMeter } from '../src/metering/usageMeter.ts';
import { PLAN_RATE_LIMITS, TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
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
import { ApiClient } from '../web/src/lib/apiClient.ts';

async function startPhase3FrontendHarness() {
  let currentMs = Date.UTC(2026, 11, 24, 14, 0, 0);
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'fe-phase3-secret-at-least-32-characters-long',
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
    api: new ApiClient({ baseUrl: `http://127.0.0.1:${address.port}` }),
    baseUrl: `http://127.0.0.1:${address.port}`,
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

test('ApiClient Phase 3 methods: API key CRUD, monthly quota, and 429 throttled spike tracking', async (t) => {
  const h = await startPhase3FrontendHarness();
  t.after(() => h.close());

  const reg = await h.api.register({
    email: 'fe3@keys.io',
    password: 'Password#2026',
    fullName: 'FE Phase3 Owner',
    tenantName: 'FE3 Org',
    tenantSlug: 'fe3-org',
  });

  // 1. Create API Key (show-once plaintext_key) -> list (masked) -> revoke
  const created = await h.api.createApiKey({
    name: 'Dashboard Key',
    scopes: ['projects:read', 'projects:write'],
    environment: 'live',
  });
  assert.match(created.plaintext_key, /^org_live_/);

  const list1 = await h.api.listApiKeys();
  assert.equal(list1.api_keys.length, 1);
  assert.equal(list1.api_keys[0].status, 'active');

  const revoked = await h.api.revokeApiKey(created.api_key.id);
  assert.equal(revoked.api_key.status, 'revoked');

  // 2. Exhaust Free-tier 60 req/min limit to trigger 429 spikes
  // (3 requests already spent on createApiKey, listApiKeys, revokeApiKey)
  for (let i = 0; i < PLAN_RATE_LIMITS.free - 3; i += 1) {
    await h.api.listProjects();
  }

  // Trigger 2 throttled (429) requests
  const t1 = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${reg.access_token}` },
  });
  const t2 = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${reg.access_token}` },
  });
  assert.equal(t1.status, 429);
  assert.equal(t2.status, 429);

  // Advance 61s so GET /usage succeeds in the next minute window
  h.advanceMs(61_000);
  await h.flushWorker.flushOnce();

  const usage = await h.api.getUsage('24h');
  assert.equal(usage.plan, 'free');
  assert.equal(usage.quota.monthly_limit, 10_000);
  assert.equal(usage.quota.current_month_requests, 60); // 60 completed requests prior to this GET /usage
  assert.equal(usage.quota.range_throttled_requests, 2);
  assert.equal(usage.series.length, 1);
  assert.equal(usage.series[0].rate_limited_requests, 2);

  // Subsequent GET /usage reflects the previous GET /usage call as well
  const usage2 = await h.api.getUsage('24h');
  assert.equal(usage2.quota.current_month_requests, 61);
});
