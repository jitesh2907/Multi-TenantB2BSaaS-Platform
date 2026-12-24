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
import { ApiClient, ApiError, isUpgradeRequiredError } from '../web/src/lib/apiClient.ts';
import {
  computeQuotaBar,
  formatPlanPrice,
  getSubscriptionStatusBadge,
  upgradeContextFromApiError,
} from '../web/src/lib/billingHelpers.ts';

async function startPhase4FrontendHarness() {
  const currentMs = Date.UTC(2026, 11, 24, 14, 0, 0);
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'fe-phase4-secret-at-least-32-characters-long',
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
  const usageMeter = new UsageMeter({ redis, nowMs });
  const usageService = new UsageService({ usageRepo, authRepo, redis, nowMs });

  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_fe_phase4' };
    },
    async createCheckoutSession({ planId }) {
      return {
        id: `cs_fe_${planId}`,
        url: `https://checkout.stripe.test/session/cs_fe_${planId}`,
      };
    },
    async createPortalSession() {
      return {
        id: 'bps_fe_1',
        url: 'https://billing.stripe.test/portal/bps_fe_1',
      };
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
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Billing UI helpers format status pills, pricing, quota bars, and contextual upgrade prompts', () => {
  assert.deepEqual(
    getSubscriptionStatusBadge({
      status: 'active',
      cancelAtPeriodEnd: false,
      currentPeriodEnd: null,
    }),
    { label: 'Active', tone: 'active' },
  );

  assert.deepEqual(
    getSubscriptionStatusBadge({
      status: 'past_due',
      cancelAtPeriodEnd: false,
      currentPeriodEnd: '2027-01-15T00:00:00.000Z',
    }),
    { label: 'Past Due', tone: 'warning' },
  );

  assert.deepEqual(
    getSubscriptionStatusBadge({
      status: 'active',
      cancelAtPeriodEnd: true,
      currentPeriodEnd: '2027-01-15T00:00:00.000Z',
    }),
    { label: 'Cancels on Jan 15, 2027', tone: 'warning' },
  );

  assert.equal(formatPlanPrice(0, 'usd', 'monthly'), '$0 / mo');
  assert.equal(formatPlanPrice(2900, 'usd', 'monthly'), '$29 / mo');

  assert.deepEqual(computeQuotaBar(3, 3), {
    used: 3,
    limit: 3,
    percent: 100,
    atLimit: true,
    nearLimit: false,
  });
  assert.deepEqual(computeQuotaBar(8, 10), {
    used: 8,
    limit: 10,
    percent: 80,
    atLimit: false,
    nearLimit: true,
  });

  const seatPrompt = upgradeContextFromApiError(
    new ApiError(402, 'Seat limit reached', 'upgrade_required', {
      resource: 'members',
      current: 3,
      limit: 3,
      plan_id: 'free',
    }),
  );
  assert.equal(seatPrompt.badgeText, 'Seat Limit');
  assert.equal(seatPrompt.recommendedPlan, 'pro');
  assert.match(seatPrompt.description, /3 of 3 seats/);

  const csvPrompt = upgradeContextFromApiError(
    new ApiError(402, 'Feature locked', 'upgrade_required', {
      feature: 'audit_log_export',
      plan_id: 'free',
    }),
  );
  assert.equal(csvPrompt.badgeText, 'Pro Feature');
  assert.match(csvPrompt.title, /CSV Export/);
});

test('ApiClient Phase 4 methods fetch plans & billing status, launch checkout/portal, and parse 402 upgrade_required errors', async (t) => {
  const h = await startPhase4FrontendHarness();
  t.after(() => h.close());

  const api = new ApiClient({ baseUrl: h.baseUrl });

  // 1. Public catalog works before login
  const publicPlans = await api.listBillingPlans();
  assert.equal(publicPlans.plans.length, 3);
  assert.equal(publicPlans.plans[1].price_cents, 2900);

  // 2. Register workspace Owner
  const reg = await api.register({
    email: 'fe-billing@example.com',
    password: 'StrongPassword#2026',
    fullName: 'FE Billing Owner',
    tenantName: 'FE Billing Org',
    tenantSlug: 'fe-billing-org',
  });
  const tenantId = reg.active_tenant.id;

  // 3. Fill Free tier seat cap (1 owner + 2 invites = 3/3) and verify 3rd throws structured 402 ApiError
  await api.createInvitation({ email: 'seat1@example.com', role: 'member' });
  await api.createInvitation({ email: 'seat2@example.com', role: 'viewer' });

  let seatErr: unknown = null;
  try {
    await api.createInvitation({ email: 'seat3@example.com', role: 'member' });
  } catch (err) {
    seatErr = err;
  }
  assert.ok(isUpgradeRequiredError(seatErr));
  assert.equal(seatErr.details?.resource, 'members');
  assert.equal(seatErr.details?.current, 3);
  assert.equal(seatErr.details?.limit, 3);

  // 4. Locked CSV export on Free throws structured 402 upgrade_required ApiError
  let csvErr: unknown = null;
  try {
    await api.downloadAuditLogsCsv({});
  } catch (err) {
    csvErr = err;
  }
  assert.ok(isUpgradeRequiredError(csvErr));
  assert.equal(csvErr.details?.feature, 'audit_log_export');

  // 5. GET /billing/status reflects live seats & limits
  const status = await api.getBillingStatus();
  assert.equal(status.effective_plan.id, 'free');
  assert.deepEqual(status.quota_usage.members, {
    used: 3,
    active: 1,
    pending_invitations: 2,
    limit: 3,
  });

  // 6. Owner launches Stripe Checkout and Customer Portal URLs
  const checkout = await api.createCheckoutSession({ planId: 'pro' });
  assert.equal(checkout.session_id, 'cs_fe_pro');
  assert.equal(checkout.checkout_url, 'https://checkout.stripe.test/session/cs_fe_pro');

  const portal = await api.createPortalSession();
  assert.equal(portal.portal_url, 'https://billing.stripe.test/portal/bps_fe_1');

  // 7. Webhook updates subscription to Pro with cancel_at_period_end -> status reflects it cleanly
  await h.billingRepo.updateTenantSubscription({
    tenantId,
    planId: 'pro',
    subscriptionStatus: 'active',
    currentPeriodEnd: new Date('2027-02-01T00:00:00.000Z'),
    cancelAtPeriodEnd: true,
  });
  const updatedStatus = await api.getBillingStatus();
  assert.equal(updatedStatus.effective_plan.id, 'pro');
  assert.equal(updatedStatus.subscription.cancel_at_period_end, true);
  assert.equal(updatedStatus.features.audit_log_export, true);
});
