import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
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
import { UsageService } from '../src/services/usageService.ts';
import {
  BillingWebhookService,
  InProcessBackgroundQueue,
} from '../src/services/webhookService.ts';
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

const WEBHOOK_SECRET = 'whsec_phase4_verify_secret_32bytes';

function signStripePayload(rawBody: string, secret: string, tsSeconds: number): string {
  const sig = createHmac('sha256', secret).update(`${tsSeconds}.${rawBody}`, 'utf8').digest('hex');
  return `t=${tsSeconds},v1=${sig}`;
}

test('Phase 4 verification checklist: webhook upgrade, event replay deduplication, Free entitlements, and graceful cancel with billing.plan_changed audit', async (t) => {
  const currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'phase4-verify-jwt-secret-at-least-32',
    STRIPE_WEBHOOK_SECRET: WEBHOOK_SECRET,
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const authRepo = new InMemoryAuthRepository();
  const billingRepo = new InMemoryBillingRepository(authRepo);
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
  const entitlementsService = new EntitlementsService({
    billingRepo,
    authRepo,
    projectRepo,
    invitationRepo,
    apiKeyRepo,
    nowMs,
  });
  const usageService = new UsageService({ usageRepo, authRepo, redis, nowMs });

  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_verify_p4' };
    },
    async createCheckoutSession() {
      return { id: 'cs_verify_p4', url: 'https://checkout.stripe.test/cs_verify_p4' };
    },
    async createPortalSession() {
      return { id: 'bps_verify_p4', url: 'https://billing.stripe.test/bps_verify_p4' };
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
  const webhookService = new BillingWebhookService({
    billingRepo,
    redis,
    rateLimiter,
    auditService,
    backgroundQueue: new InProcessBackgroundQueue(),
    config,
    nowSeconds,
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
      webhookService,
      rateLimiter,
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
  const baseUrl = `http://127.0.0.1:${address.port}`;
  t.after(() => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))));

  // Register Free workspace Owner
  const regRes = await fetch(`${baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'verify4@example.com',
      password: 'Password#2026',
      full_name: 'Verify Owner',
      tenant_name: 'Verify Org',
      tenant_slug: 'verify-org-p4',
    }),
  });
  assert.equal(regRes.status, 201);
  const {
    access_token: token,
    active_tenant: { id: tenantId },
  } = (await regRes.json()) as { access_token: string; active_tenant: { id: string } };

  // 1. Free plan: attempt inviting beyond max_members (3) and exporting audit CSV
  await fetch(`${baseUrl}/invitations`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'u1@example.com', role: 'member' }),
  });
  await fetch(`${baseUrl}/invitations`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'u2@example.com', role: 'viewer' }),
  });
  const blockedInvite = await fetch(`${baseUrl}/invitations`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'u3@example.com', role: 'member' }),
  });
  assert.equal(blockedInvite.status, 402);
  const blockedInviteBody = (await blockedInvite.json()) as { code: string; details: { resource: string } };
  assert.equal(blockedInviteBody.code, 'upgrade_required');
  assert.equal(blockedInviteBody.details.resource, 'members');

  const blockedCsv = await fetch(`${baseUrl}/audit-logs/export`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(blockedCsv.status, 402);
  assert.equal(((await blockedCsv.json()) as { code: string }).code, 'upgrade_required');
  assert.equal(blockedCsv.headers.get('X-RateLimit-Limit'), '60');
  assert.equal(await redis.get(`tenant_plan:${tenantId}`), 'free');

  // 2. Initiate checkout & deliver Stripe checkout.session.completed webhook -> plan flips to pro & Redis updates
  const checkoutRes = await fetch(`${baseUrl}/billing/checkout`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ plan_id: 'pro' }),
  });
  assert.equal(checkoutRes.status, 200);

  const checkoutEventRaw = JSON.stringify({
    id: 'evt_verify_checkout_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_verify_p4',
        customer: 'cus_verify_p4',
        subscription: 'sub_verify_p4',
        payment_status: 'paid',
        metadata: { tenant_id: tenantId, plan_id: 'pro' },
      },
    },
  });
  const checkoutSig = signStripePayload(checkoutEventRaw, WEBHOOK_SECRET, nowSeconds());

  const whRes1 = await fetch(`${baseUrl}/webhooks/stripe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Stripe-Signature': checkoutSig },
    body: checkoutEventRaw,
  });
  assert.equal(whRes1.status, 200);

  const updatedTenant = (await billingRepo.getTenantBilling(tenantId))!.tenant;
  assert.equal(updatedTenant.plan_id, 'pro');

  // Cache was evicted on webhook and refreshed on next API request to Pro (1000 req/min)
  const proCheck = await fetch(`${baseUrl}/billing/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(proCheck.status, 200);
  assert.equal(proCheck.headers.get('X-RateLimit-Limit'), '1000');
  assert.equal(await redis.get(`tenant_plan:${tenantId}`), 'pro');

  // 3. Replay exact same webhook event -> 200 OK deduplicated with NO duplicate audit logs
  const auditCountBeforeReplay = auditRepo.logs.length;
  const whReplay = await fetch(`${baseUrl}/webhooks/stripe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Stripe-Signature': checkoutSig },
    body: checkoutEventRaw,
  });
  assert.equal(whReplay.status, 200);
  const replayBody = (await whReplay.json()) as { received: boolean; deduplicated?: boolean };
  assert.equal(replayBody.received, true);
  assert.equal(replayBody.deduplicated, true);
  assert.equal(auditRepo.logs.length, auditCountBeforeReplay);

  // 4. Create 5 projects on Pro, then cancel subscription -> retains 5 readable, blocks 6th, logs billing.plan_changed
  for (let i = 1; i <= 5; i += 1) {
    const pRes = await fetch(`${baseUrl}/projects`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Pro Project ${i}` }),
    });
    assert.equal(pRes.status, 201);
  }

  const cancelEventRaw = JSON.stringify({
    id: 'evt_verify_cancel_1',
    type: 'customer.subscription.deleted',
    data: {
      object: {
        id: 'sub_verify_p4',
        customer: 'cus_verify_p4',
        status: 'canceled',
        metadata: { tenant_id: tenantId },
      },
    },
  });
  const cancelRes = await fetch(`${baseUrl}/webhooks/stripe`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Stripe-Signature': signStripePayload(cancelEventRaw, WEBHOOK_SECRET, nowSeconds()),
    },
    body: cancelEventRaw,
  });
  assert.equal(cancelRes.status, 200);

  // Existing 5 projects remain intact & readable
  const listRes = await fetch(`${baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(listRes.status, 200);
  assert.equal(listRes.headers.get('X-RateLimit-Limit'), '60');
  assert.equal(((await listRes.json()) as { projects: unknown[] }).projects.length, 5);

  // Creating a 6th project is blocked with 402 upgrade_required
  const sixthRes = await fetch(`${baseUrl}/projects`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'Blocked Project 6' }),
  });
  assert.equal(sixthRes.status, 402);
  assert.equal(((await sixthRes.json()) as { code: string }).code, 'upgrade_required');

  // Verify billing.plan_changed audit entries for both upgrade and cancellation
  const planChangedLogs = auditRepo.logs.filter(
    (l) => l.tenant_id === tenantId && l.action === 'billing.plan_changed',
  );
  assert.equal(planChangedLogs.length, 2);
  const log0Before = planChangedLogs[0].metadata.before as Record<string, unknown> | undefined;
  const log0After = planChangedLogs[0].metadata.after as Record<string, unknown> | undefined;
  const log1Before = planChangedLogs[1].metadata.before as Record<string, unknown> | undefined;
  const log1After = planChangedLogs[1].metadata.after as Record<string, unknown> | undefined;
  assert.equal(log0Before?.plan_id, 'free');
  assert.equal(log0After?.plan_id, 'pro');
  assert.equal(log1Before?.plan_id, 'pro');
  assert.equal(log1After?.plan_id, 'free');
});
