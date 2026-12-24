import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import type { StripeGateway } from '../src/billing/stripeClient.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { UsageMeter } from '../src/metering/usageMeter.ts';
import { TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { BillingService } from '../src/services/billingService.ts';
import { EntitlementsService } from '../src/services/entitlementsService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import { UsageService } from '../src/services/usageService.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryBillingRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
  InMemoryUsageRepository,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

async function createPhase4EndpointsHarness() {
  const currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'phase4-billing-endpoints-secret-32c',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const authRepo = new InMemoryAuthRepository();
  const billingRepo = new InMemoryBillingRepository(authRepo);
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo, nowMs);
  const auditRepo = new InMemoryAuditLogRepository(nowMs);
  const apiKeyRepo = new InMemoryApiKeyRepository(authRepo);
  const usageRepo = new InMemoryUsageRepository();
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
  const entitlementsService = new EntitlementsService({
    billingRepo,
    authRepo,
    projectRepo,
    invitationRepo,
    apiKeyRepo,
    nowMs,
  });
  const usageMeter = new UsageMeter({ redis, nowMs });
  const usageService = new UsageService({ usageRepo, authRepo, redis, nowMs });

  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_phase4' };
    },
    async createCheckoutSession() {
      return { id: 'cs_phase4', url: 'https://checkout.stripe.test/phase4' };
    },
    async createPortalSession() {
      return { id: 'bps_phase4', url: 'https://billing.stripe.test/phase4' };
    },
  };

  const billingService = new BillingService({
    billingRepo,
    authRepo,
    stripe: mockStripe,
    auditService,
    entitlementsService,
    usageService,
    config,
  });
  const rateLimiter = new TenantRateLimiter({
    redis,
    authRepo,
    entitlementsService,
    nowMs,
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
      apiKeyService,
      billingService,
      rateLimiter,
      usageMeter,
      usageRepo,
      usageService,
      entitlementsService,
      projectRepo,
      config,
      nowSeconds,
    }),
  );

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    billingRepo,
    nowMs,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('GET /billing/plans returns public & authenticated plan catalog with pricing and limits', async (t) => {
  const h = await createPhase4EndpointsHarness();
  t.after(() => h.close());

  // 1. Public unauthenticated access succeeds
  const publicRes = await fetch(`${h.baseUrl}/billing/plans`);
  assert.equal(publicRes.status, 200);
  const publicJson = (await publicRes.json()) as {
    plans: Array<{
      id: string;
      name: string;
      price_cents: number;
      currency: string;
      limits_json: { max_projects: number; monthly_api_quota: number };
    }>;
  };
  assert.equal(publicJson.plans.length, 3);
  assert.deepEqual(
    publicJson.plans.map((p) => [p.id, p.price_cents, p.currency]),
    [
      ['free', 0, 'usd'],
      ['pro', 2900, 'usd'],
      ['enterprise', 19900, 'usd'],
    ],
  );
  assert.equal(publicJson.plans[1].limits_json.max_projects, 50);

  // 2. Authenticated access also succeeds and includes rate-limit headers
  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'catalog@billing.io',
      password: 'Password#2026',
      full_name: 'Catalog Owner',
      tenant_name: 'Catalog Org',
      tenant_slug: 'catalog-org',
    }),
  });
  const { access_token: token } = (await reg.json()) as { access_token: string };

  const authRes = await fetch(`${h.baseUrl}/billing/plans`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(authRes.status, 200);
  assert.equal(authRes.headers.get('X-RateLimit-Limit'), '60');
  const authJson = (await authRes.json()) as { plans: Array<{ id: string }> };
  assert.equal(authJson.plans.length, 3);
});

test('GET /billing/status returns active plan, subscription status, period end, and live quota usage vs limits', async (t) => {
  const h = await createPhase4EndpointsHarness();
  t.after(() => h.close());

  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'status@billing.io',
      password: 'Password#2026',
      full_name: 'Status Owner',
      tenant_name: 'Status Org',
      tenant_slug: 'status-org',
    }),
  });
  const {
    access_token: token,
    active_tenant: { id: tenantId },
  } = (await reg.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  const renewalDate = new Date(h.nowMs() + 20 * 86_400_000);
  await h.billingRepo.updateTenantSubscription({
    tenantId,
    planId: 'pro',
    subscriptionStatus: 'trialing',
    currentPeriodEnd: renewalDate,
    cancelAtPeriodEnd: false,
  });

  // Create 2 projects, 1 invitation, and 1 API key so live usage counters are populated
  for (const name of ['Alpha', 'Beta']) {
    const pRes = await fetch(`${h.baseUrl}/projects`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ name }),
    });
    assert.equal(pRes.status, 201);
  }
  const invRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ email: 'teammate@billing.io', role: 'member' }),
  });
  assert.equal(invRes.status, 201);

  const keyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ name: 'Status Key', scopes: ['projects:read'] }),
  });
  assert.equal(keyRes.status, 201);

  const statusRes = await fetch(`${h.baseUrl}/billing/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(statusRes.status, 200);
  const statusJson = (await statusRes.json()) as {
    tenant_id: string;
    plan: { id: string; price_cents: number };
    effective_plan: { id: string };
    subscription: {
      status: string;
      current_period_end: string;
      cancel_at_period_end: boolean;
    };
    quota_usage: {
      members: { used: number; active: number; pending_invitations: number; limit: number };
      projects: { used: number; limit: number };
      api_keys: { used: number; limit: number };
      monthly_api_requests: { used: number; limit: number };
      rate_limit_per_min: number;
    };
  };

  assert.equal(statusJson.tenant_id, tenantId);
  assert.equal(statusJson.plan.id, 'pro');
  assert.equal(statusJson.plan.price_cents, 2900);
  assert.equal(statusJson.effective_plan.id, 'pro');
  assert.equal(statusJson.subscription.status, 'trialing');
  assert.equal(statusJson.subscription.current_period_end, renewalDate.toISOString());
  assert.equal(statusJson.subscription.cancel_at_period_end, false);
  assert.deepEqual(statusJson.quota_usage.members, {
    used: 2,
    active: 1,
    pending_invitations: 1,
    limit: 25,
  });
  assert.deepEqual(statusJson.quota_usage.projects, { used: 2, limit: 50 });
  assert.deepEqual(statusJson.quota_usage.api_keys, { used: 1, limit: 20 });
  assert.equal(statusJson.quota_usage.monthly_api_requests.limit, 250_000);
  assert.ok(statusJson.quota_usage.monthly_api_requests.used >= 4);
  assert.equal(statusJson.quota_usage.rate_limit_per_min, 1000);
});
