import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import type { StripeGateway } from '../src/billing/stripeClient.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { BillingService } from '../src/services/billingService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  BillingWebhookService,
  InProcessBackgroundQueue,
  type BackgroundSideEffect,
} from '../src/services/webhookService.ts';
import {
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryBillingRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

const WEBHOOK_SECRET = 'whsec_test_webhook_secret_32_bytes';

function signStripeEvent(rawBody: string, secret: string, tsSeconds: number): string {
  const sig = createHmac('sha256', secret).update(`${tsSeconds}.${rawBody}`, 'utf8').digest('hex');
  return `t=${tsSeconds},v1=${sig}`;
}

async function createWebhookHarness() {
  const currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'webhook-test-jwt-secret-at-least-32-chars',
    STRIPE_WEBHOOK_SECRET: WEBHOOK_SECRET,
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const bgJobs: BackgroundSideEffect[] = [];
  const backgroundQueue = new InProcessBackgroundQueue((job) => {
    bgJobs.push(job);
  });

  const authRepo = new InMemoryAuthRepository();
  const billingRepo = new InMemoryBillingRepository(authRepo);
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo, nowMs);
  const auditRepo = new InMemoryAuditLogRepository(nowMs);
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
  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_unused' };
    },
    async createCheckoutSession() {
      return { id: 'cs_unused', url: 'https://checkout.stripe.test/unused' };
    },
    async createPortalSession() {
      return { id: 'bps_unused', url: 'https://billing.stripe.test/unused' };
    },
  };
  const billingService = new BillingService({
    billingRepo,
    authRepo,
    stripe: mockStripe,
    auditService,
    config,
  });
  const rateLimiter = new TenantRateLimiter({ redis, authRepo, nowMs });
  const webhookService = new BillingWebhookService({
    billingRepo,
    redis,
    rateLimiter,
    auditService,
    backgroundQueue,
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
      rateLimiter,
      billingService,
      webhookService,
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
    nowSeconds,
    authRepo,
    billingRepo,
    auditRepo,
    backgroundQueue,
    bgJobs,
    sendWebhook: async (event: Record<string, unknown>, overrideSig?: string) => {
      const raw = JSON.stringify(event);
      const sig = overrideSig ?? signStripeEvent(raw, WEBHOOK_SECRET, nowSeconds());
      return fetch(`${`http://127.0.0.1:${address.port}`}/webhooks/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(sig ? { 'Stripe-Signature': sig } : {}),
        },
        body: raw,
      });
    },
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Stripe webhook verifies raw-body HMAC signature, deduplicates by event_id, syncs subscription/plan, and evicts Redis cache', async (t) => {
  const h = await createWebhookHarness();
  t.after(() => h.close());

  // 1. Register tenant (starts on Free = 60 req/min)
  const reg = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'wh@billing.io',
      password: 'Password#2026',
      full_name: 'WH Owner',
      tenant_name: 'Webhook Org',
      tenant_slug: 'webhook-org',
    }),
  });
  const owner = (await reg.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };
  const tenantId = owner.active_tenant.id;

  // Prime Redis plan cache (tenant_plan:<id> = 'free', limit = 60)
  const freeReq = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(freeReq.headers.get('x-ratelimit-limit'), '60');

  // 2. Reject invalid/missing Stripe-Signature with 400
  const badSigRes = await h.sendWebhook(
    { id: 'evt_bad', type: 'checkout.session.completed', data: { object: {} } },
    't=1700000000,v1=deadbeef',
  );
  assert.equal(badSigRes.status, 400);

  // 3. checkout.session.completed (no auth header!) links customer & subscription
  const evtCheckout = {
    id: 'evt_checkout_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_123',
        customer: 'cus_wh_1',
        subscription: 'sub_wh_1',
        payment_status: 'paid',
        metadata: { tenant_id: tenantId, plan_id: 'pro' },
      },
    },
  };
  const checkoutRes = await h.sendWebhook(evtCheckout);
  assert.equal(checkoutRes.status, 200);
  const checkoutBody = (await checkoutRes.json()) as { received: boolean; status: string };
  assert.equal(checkoutBody.received, true);
  assert.equal(checkoutBody.status, 'processed');

  // Immediate Redis cache eviction: next request sees Pro rate limit (1000 req/min)!
  const proReq = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(proReq.headers.get('x-ratelimit-limit'), '1000');

  // 4. Duplicate delivery of evt_checkout_1 -> 200 OK deduplicated, no re-processing
  const dupRes = await h.sendWebhook(evtCheckout);
  assert.equal(dupRes.status, 200);
  const dupBody = (await dupRes.json()) as { deduplicated?: boolean; status: string };
  assert.equal(dupBody.deduplicated, true);

  // 5. customer.subscription.updated -> upgrades to Enterprise (price_enterprise_monthly) + cancel_at_period_end
  const periodEndSec = h.nowSeconds() + 30 * 86_400;
  const subUpdatedRes = await h.sendWebhook({
    id: 'evt_sub_upd_1',
    type: 'customer.subscription.updated',
    data: {
      object: {
        id: 'sub_wh_1',
        customer: 'cus_wh_1',
        status: 'active',
        current_period_end: periodEndSec,
        cancel_at_period_end: true,
        metadata: { tenant_id: tenantId },
        items: { data: [{ price: { id: 'price_enterprise_monthly' } }] },
      },
    },
  });
  assert.equal(subUpdatedRes.status, 200);

  const entReq = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(entReq.headers.get('x-ratelimit-limit'), '10000');

  const tenantAfterEnt = (await h.billingRepo.getTenantBilling(tenantId))!.tenant;
  assert.equal(tenantAfterEnt.plan_id, 'enterprise');
  assert.equal(tenantAfterEnt.cancel_at_period_end, true);

  // 6. invoice.payment_failed -> transitions to past_due, logs billing.payment_failed audit, enqueues bg email
  const failRes = await h.sendWebhook({
    id: 'evt_inv_fail_1',
    type: 'invoice.payment_failed',
    data: {
      object: {
        id: 'in_fail_1',
        customer: 'cus_wh_1',
        amount_due: 9900,
      },
    },
  });
  assert.equal(failRes.status, 200);
  await h.backgroundQueue.drain();

  const tenantPastDue = (await h.billingRepo.getTenantBilling(tenantId))!.tenant;
  assert.equal(tenantPastDue.subscription_status, 'past_due');
  assert.ok(
    h.auditRepo.logs.some(
      (l) =>
        l.tenant_id === tenantId &&
        l.action === 'billing.payment_failed' &&
        l.actor_id === null,
    ),
  );
  assert.ok(
    h.bgJobs.some((j) => j.type === 'billing.payment_failed_email' && j.tenantId === tenantId),
  );

  // 7. invoice.paid -> restores active status
  const paidRes = await h.sendWebhook({
    id: 'evt_inv_paid_1',
    type: 'invoice.paid',
    data: {
      object: {
        id: 'in_paid_1',
        customer: 'cus_wh_1',
        lines: { data: [{ period: { end: periodEndSec + 30 * 86_400 } }] },
      },
    },
  });
  assert.equal(paidRes.status, 200);
  assert.equal((await h.billingRepo.getTenantBilling(tenantId))!.tenant.subscription_status, 'active');

  // 8. customer.subscription.deleted -> downgrades to free & evicts Redis cache back to 60 req/min
  const delRes = await h.sendWebhook({
    id: 'evt_sub_del_1',
    type: 'customer.subscription.deleted',
    data: {
      object: {
        id: 'sub_wh_1',
        customer: 'cus_wh_1',
        status: 'canceled',
        metadata: { tenant_id: tenantId },
      },
    },
  });
  assert.equal(delRes.status, 200);

  const downgraded = (await h.billingRepo.getTenantBilling(tenantId))!.tenant;
  assert.equal(downgraded.plan_id, 'free');
  assert.equal(downgraded.subscription_status, 'canceled');

  const backToFreeReq = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(backToFreeReq.headers.get('x-ratelimit-limit'), '60');

  // 9. All billing.* webhook lifecycle events were recorded into audit_logs
  const tenantBillingActions = h.auditRepo.logs
    .filter((l) => l.tenant_id === tenantId && l.action.startsWith('billing.'))
    .map((l) => l.action);
  for (const expectedAction of [
    'billing.checkout_completed',
    'billing.subscription_updated',
    'billing.payment_failed',
    'billing.invoice_paid',
    'billing.subscription_deleted',
  ]) {
    assert.ok(
      tenantBillingActions.includes(expectedAction),
      `Expected audit_logs to contain ${expectedAction}, got ${tenantBillingActions.join(', ')}`,
    );
  }
});
