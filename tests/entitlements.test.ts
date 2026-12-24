import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import type { StripeGateway } from '../src/billing/stripeClient.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { BillingService } from '../src/services/billingService.ts';
import { EntitlementsService } from '../src/services/entitlementsService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryBillingRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

async function createEntitlementsHarness() {
  let currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const advanceMs = (deltaMs: number) => {
    currentMs += deltaMs;
  };
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'entitlements-test-jwt-secret-at-least-32',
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
    pastDueGraceDays: 7,
    nowMs,
  });

  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_entitlements' };
    },
    async createCheckoutSession() {
      return { id: 'cs_entitlements', url: 'https://checkout.stripe.test/entitlements' };
    },
    async createPortalSession() {
      return { id: 'bps_entitlements', url: 'https://billing.stripe.test/entitlements' };
    },
  };

  const billingService = new BillingService({
    billingRepo,
    authRepo,
    stripe: mockStripe,
    auditService,
    entitlementsService,
    config,
  });
  const rateLimiter = new TenantRateLimiter({
    redis,
    authRepo,
    entitlementsService,
    nowMs,
  });

  const handler = createRequestHandler({
    authService,
    tenantService,
    memberService,
    invitationService,
    auditService,
    apiKeyService,
    billingService,
    rateLimiter,
    entitlementsService,
    projectRepo,
    config,
    nowSeconds,
  });

  const server: Server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    authRepo,
    billingRepo,
    rateLimiter,
    advanceMs,
    nowMs,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function apiJson(baseUrl: string, path: string, token: string, method = 'GET', body?: unknown) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = null;
  }
  return { status: res.status, text, json, headers: res.headers };
}

test('Free tier enforces hard caps on members (active + pending), projects, and API keys with 402 upgrade_required', async () => {
  const h = await createEntitlementsHarness();
  try {
    const reg = await fetch(`${h.baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'owner-caps@example.com',
        password: 'StrongPassword123!',
        full_name: 'Caps Owner',
        tenant_name: 'Caps Org',
        tenant_slug: 'caps-org',
      }),
    });
    assert.equal(reg.status, 201);
    const regBody = (await reg.json()) as {
      access_token: string;
      active_tenant: { id: string };
    };
    const token = regBody.access_token;

    // Free max_members = 3 (1 owner already active -> 2 invites allowed, 3rd rejected)
    const inv1 = await apiJson(h.baseUrl, '/invitations', token, 'POST', {
      email: 'm1@example.com',
      role: 'member',
    });
    assert.equal(inv1.status, 201);
    const inv2 = await apiJson(h.baseUrl, '/invitations', token, 'POST', {
      email: 'm2@example.com',
      role: 'viewer',
    });
    assert.equal(inv2.status, 201);

    const inv3 = await apiJson(h.baseUrl, '/invitations', token, 'POST', {
      email: 'm3@example.com',
      role: 'member',
    });
    assert.equal(inv3.status, 402);
    assert.equal(inv3.json?.code, 'upgrade_required');
    assert.deepEqual(inv3.json?.details, {
      resource: 'members',
      current: 3,
      active_members: 1,
      pending_invitations: 2,
      limit: 3,
      plan_id: 'free',
    });

    // Free max_projects = 3
    for (let i = 1; i <= 3; i += 1) {
      const p = await apiJson(h.baseUrl, '/projects', token, 'POST', { name: `Proj ${i}` });
      assert.equal(p.status, 201);
    }
    const p4 = await apiJson(h.baseUrl, '/projects', token, 'POST', { name: 'Proj 4' });
    assert.equal(p4.status, 402);
    assert.equal(p4.json?.code, 'upgrade_required');
    assert.deepEqual(p4.json?.details, {
      resource: 'projects',
      current: 3,
      limit: 3,
      plan_id: 'free',
    });

    // Free max_api_keys = 2
    for (let i = 1; i <= 2; i += 1) {
      const k = await apiJson(h.baseUrl, '/api-keys', token, 'POST', {
        name: `Key ${i}`,
        scopes: ['projects:read'],
      });
      assert.equal(k.status, 201);
    }
    const k3 = await apiJson(h.baseUrl, '/api-keys', token, 'POST', {
      name: 'Key 3',
      scopes: ['projects:read'],
    });
    assert.equal(k3.status, 402);
    assert.equal(k3.json?.code, 'upgrade_required');
    assert.deepEqual(k3.json?.details, {
      resource: 'api_keys',
      current: 2,
      limit: 2,
      plan_id: 'free',
    });
  } finally {
    await h.close();
  }
});

test('audit_log_export feature flag blocks Free org with 402 and allows Pro org', async () => {
  const h = await createEntitlementsHarness();
  try {
    const reg = await fetch(`${h.baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'feat-owner@example.com',
        password: 'StrongPassword123!',
        full_name: 'Feature Owner',
        tenant_name: 'Feature Org',
        tenant_slug: 'feature-org',
      }),
    });
    const regBody = (await reg.json()) as {
      access_token: string;
      active_tenant: { id: string };
    };
    const token = regBody.access_token;
    const tenantId = regBody.active_tenant.id;

    // Blocked on Free
    const freeExport = await apiJson(h.baseUrl, '/audit-logs/export', token);
    assert.equal(freeExport.status, 402);
    assert.equal(freeExport.json?.code, 'upgrade_required');
    assert.deepEqual(freeExport.json?.details, {
      feature: 'audit_log_export',
      plan_id: 'free',
    });

    // Upgrade tenant to Pro
    await h.billingRepo.updateTenantSubscription({
      tenantId,
      planId: 'pro',
      subscriptionStatus: 'active',
    });

    const proExport = await apiJson(h.baseUrl, '/audit-logs/export', token);
    assert.equal(proExport.status, 200);
    assert.match(proExport.text, /id,tenant_id,actor_id,action/);
  } finally {
    await h.close();
  }
});

test('past_due subscription grants 7-day grace period with warning banner, then falls back to Free after grace expires', async () => {
  const h = await createEntitlementsHarness();
  try {
    const reg = await fetch(`${h.baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'grace-owner@example.com',
        password: 'StrongPassword123!',
        full_name: 'Grace Owner',
        tenant_name: 'Grace Org',
        tenant_slug: 'grace-org',
      }),
    });
    const regBody = (await reg.json()) as {
      access_token: string;
      active_tenant: { id: string };
    };
    const token = regBody.access_token;
    const tenantId = regBody.active_tenant.id;

    await h.billingRepo.updateTenantSubscription({
      tenantId,
      planId: 'pro',
      subscriptionStatus: 'active',
    });

    for (let i = 1; i <= 3; i += 1) {
      const p = await apiJson(h.baseUrl, '/projects', token, 'POST', { name: `Initial ${i}` });
      assert.equal(p.status, 201);
    }

    // Enter past_due
    await h.billingRepo.updateTenantSubscription({
      tenantId,
      subscriptionStatus: 'past_due',
      pastDueSince: new Date(h.nowMs()),
    });
    await h.rateLimiter.invalidatePlanCache(tenantId);

    const loginOwner = async (): Promise<string> => {
      const loginRes = await fetch(`${h.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'grace-owner@example.com',
          password: 'StrongPassword123!',
        }),
      });
      assert.equal(loginRes.status, 200);
      const loginBody = (await loginRes.json()) as { access_token: string };
      return loginBody.access_token;
    };

    // Day 3 (within 7-day grace): Pro limits & warning banner active
    h.advanceMs(3 * 24 * 60 * 60 * 1000);
    const day3Token = await loginOwner();
    const duringGraceSnap = await apiJson(h.baseUrl, '/entitlements', day3Token);
    assert.equal(duringGraceSnap.status, 200);
    assert.equal((duringGraceSnap.json?.effective_plan as { id: string }).id, 'pro');
    assert.equal(
      (duringGraceSnap.json?.billing_warning as { code: string } | null)?.code,
      'payment_past_due',
    );

    const billingSummary = await apiJson(h.baseUrl, '/billing', day3Token);
    assert.equal(billingSummary.status, 200);
    assert.equal(
      (billingSummary.json?.billing_warning as { code: string } | null)?.code,
      'payment_past_due',
    );

    // 4th project succeeds during grace (exceeding free limit of 3)
    const p4 = await apiJson(h.baseUrl, '/projects', day3Token, 'POST', { name: 'Grace Proj 4' });
    assert.equal(p4.status, 201);

    // Day 8 (grace expired): falls back to Free tier & Free rate limit (60)
    h.advanceMs(5 * 24 * 60 * 60 * 1000);
    await h.rateLimiter.invalidatePlanCache(tenantId);
    const day8Token = await loginOwner();

    const postGraceExport = await apiJson(h.baseUrl, '/audit-logs/export', day8Token);
    assert.equal(postGraceExport.status, 402);

    const p5 = await apiJson(h.baseUrl, '/projects', day8Token, 'POST', { name: 'Blocked Proj 5' });
    assert.equal(p5.status, 402);
    assert.equal(p5.json?.code, 'upgrade_required');
    assert.equal(p5.headers.get('X-RateLimit-Limit'), '60');
  } finally {
    await h.close();
  }
});

test('canceled Pro subscription preserves all 8 existing projects readable while blocking creation of a 9th until cleaned up', async () => {
  const h = await createEntitlementsHarness();
  try {
    const reg = await fetch(`${h.baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'downgrade-owner@example.com',
        password: 'StrongPassword123!',
        full_name: 'Downgrade Owner',
        tenant_name: 'Downgrade Org',
        tenant_slug: 'downgrade-org',
      }),
    });
    const regBody = (await reg.json()) as {
      access_token: string;
      active_tenant: { id: string };
    };
    const token = regBody.access_token;
    const tenantId = regBody.active_tenant.id;

    // Upgrade to Pro and create 8 projects
    await h.billingRepo.updateTenantSubscription({
      tenantId,
      planId: 'pro',
      subscriptionStatus: 'active',
    });

    const createdIds: string[] = [];
    for (let i = 1; i <= 8; i += 1) {
      const p = await apiJson(h.baseUrl, '/projects', token, 'POST', { name: `Project ${i}` });
      assert.equal(p.status, 201);
      createdIds.push((p.json?.project as { id: string }).id);
    }

    // Downgrade / cancel subscription -> falls back to Free (max_projects = 3)
    await h.billingRepo.updateTenantSubscription({
      tenantId,
      subscriptionStatus: 'canceled',
      pastDueSince: null,
    });
    await h.rateLimiter.invalidatePlanCache(tenantId);

    // Existing 8 projects remain completely intact and readable
    const listRes = await apiJson(h.baseUrl, '/projects', token);
    assert.equal(listRes.status, 200);
    assert.equal((listRes.json?.projects as unknown[]).length, 8);

    // Creating a 9th project is blocked with 402 upgrade_required
    const ninth = await apiJson(h.baseUrl, '/projects', token, 'POST', { name: 'Project 9' });
    assert.equal(ninth.status, 402);
    assert.equal(ninth.json?.code, 'upgrade_required');
    assert.deepEqual(ninth.json?.details, {
      resource: 'projects',
      current: 8,
      limit: 3,
      plan_id: 'free',
    });

    // Clean up 6 projects (down to 2 < Free limit of 3) -> creation is allowed again
    for (const id of createdIds.slice(0, 6)) {
      const del = await apiJson(h.baseUrl, `/projects/${id}`, token, 'DELETE');
      assert.equal(del.status, 200);
    }

    const allowedAgain = await apiJson(h.baseUrl, '/projects', token, 'POST', {
      name: 'Post-Cleanup Project',
    });
    assert.equal(allowedAgain.status, 201);
  } finally {
    await h.close();
  }
});
