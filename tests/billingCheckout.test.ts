import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { signAccessToken, type MembershipRole } from '../src/auth/jwt.ts';
import {
  verifyStripeWebhookSignature,
  type CreateCheckoutSessionInput,
  type CreatePortalSessionInput,
  type CreateStripeCustomerInput,
  type StripeGateway,
} from '../src/billing/stripeClient.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { BillingService } from '../src/services/billingService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryBillingRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

const TEST_SECRET = 'billing-checkout-secret-at-least-32-chars';

async function createBillingHarness() {
  const config = loadConfig({
    JWT_SECRET: TEST_SECRET,
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
    APP_BASE_URL: 'http://localhost:3000',
  });

  const customerCalls: CreateStripeCustomerInput[] = [];
  const checkoutCalls: CreateCheckoutSessionInput[] = [];
  const portalCalls: CreatePortalSessionInput[] = [];

  const mockStripe: StripeGateway = {
    async createCustomer(input) {
      customerCalls.push(input);
      return { id: `cus_mock_${customerCalls.length}` };
    },
    async createCheckoutSession(input) {
      checkoutCalls.push(input);
      return {
        id: `cs_mock_${checkoutCalls.length}`,
        url: `https://checkout.stripe.test/pay/cs_mock_${checkoutCalls.length}`,
      };
    },
    async createPortalSession(input) {
      portalCalls.push(input);
      return {
        id: `bps_mock_${portalCalls.length}`,
        url: `https://billing.stripe.test/session/bps_mock_${portalCalls.length}`,
      };
    },
  };

  const authRepo = new InMemoryAuthRepository();
  const billingRepo = new InMemoryBillingRepository(authRepo);
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo);
  const auditRepo = new InMemoryAuditLogRepository();
  const redis = new InMemoryRedisClient();
  const sessionStore = new RedisSessionStore(redis, config.refreshTokenTtlSeconds);
  const auditService = new AuditService(auditRepo);
  const authService = new AuthService({
    authRepo,
    sessionStore,
    config,
    argon2Options: { memory: 4096, passes: 1, parallelism: 1 },
  });
  const tenantService = new TenantService({ authRepo, sessionStore, config });
  const memberService = new MemberService({ authRepo, sessionStore, auditService, config });
  const invitationService = new InvitationService({
    invitationRepo,
    authRepo,
    sessionStore,
    auditService,
    mailer: { async sendInvite() {} },
    config,
  });
  const billingService = new BillingService({
    billingRepo,
    authRepo,
    stripe: mockStripe,
    auditService,
    config,
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
      billingService,
      projectRepo,
      config,
    }),
  );

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    authRepo,
    customerCalls,
    checkoutCalls,
    portalCalls,
    issueToken: (userId: string, tenantId: string, role: MembershipRole) =>
      signAccessToken({ user_id: userId, tenant_id: tenantId, role }, TEST_SECRET, 900),
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Checkout & Customer Portal enforce Owner-only RBAC, attach tenant_id metadata, and never grant plan on redirect', async (t) => {
  const h = await createBillingHarness();
  t.after(() => h.close());

  const ownerAcct = await h.authRepo.createAccountWithTenant({
    email: 'owner@bill.io',
    passwordHash: 'hash',
    fullName: 'Billing Owner',
    tenantName: 'Bill Org',
    tenantSlug: 'bill-org',
  });
  const tenantId = ownerAcct.tenant.id;

  const adminAcct = await h.authRepo.createAccountWithTenant({
    email: 'admin@bill.io',
    passwordHash: 'hash',
    fullName: 'Billing Admin',
    tenantName: 'Admin Org',
    tenantSlug: 'admin-org',
  });
  const memberAcct = await h.authRepo.createAccountWithTenant({
    email: 'member@bill.io',
    passwordHash: 'hash',
    fullName: 'Billing Member',
    tenantName: 'Member Org',
    tenantSlug: 'member-org',
  });
  const viewerAcct = await h.authRepo.createAccountWithTenant({
    email: 'viewer@bill.io',
    passwordHash: 'hash',
    fullName: 'Billing Viewer',
    tenantName: 'Viewer Org',
    tenantSlug: 'viewer-org',
  });

  h.authRepo.addMembershipSync(adminAcct.user.id, tenantId, 'admin');
  h.authRepo.addMembershipSync(memberAcct.user.id, tenantId, 'member');
  h.authRepo.addMembershipSync(viewerAcct.user.id, tenantId, 'viewer');

  const ownerTok = h.issueToken(ownerAcct.user.id, tenantId, 'owner');
  const adminTok = h.issueToken(adminAcct.user.id, tenantId, 'admin');
  const memberTok = h.issueToken(memberAcct.user.id, tenantId, 'member');
  const viewerTok = h.issueToken(viewerAcct.user.id, tenantId, 'viewer');

  // 1. Admin/Member/Viewer are blocked (403) from checkout and portal
  for (const tok of [adminTok, memberTok, viewerTok]) {
    assert.equal(
      (
        await fetch(`${h.baseUrl}/billing/checkout`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
          body: JSON.stringify({ plan_id: 'pro' }),
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await fetch(`${h.baseUrl}/billing/portal`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
          body: JSON.stringify({}),
        })
      ).status,
      403,
    );
  }

  // 2. Owner cannot open portal before a Stripe customer exists (400)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/billing/portal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
        body: JSON.stringify({}),
      })
    ).status,
    400,
  );

  // 3. Owner initiates Pro checkout -> creates Stripe customer + checkout session with tenant_id metadata
  const checkoutRes = await fetch(`${h.baseUrl}/billing/checkout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({ plan_id: 'pro' }),
  });
  assert.equal(checkoutRes.status, 200);
  const checkoutJson = (await checkoutRes.json()) as { checkout_url: string; session_id: string };
  assert.match(checkoutJson.checkout_url, /^https:\/\/checkout\.stripe\.test/);

  assert.equal(h.customerCalls.length, 1);
  assert.equal(h.customerCalls[0].tenantId, tenantId);
  assert.equal(h.customerCalls[0].email, 'owner@bill.io');

  assert.equal(h.checkoutCalls.length, 1);
  assert.equal(h.checkoutCalls[0].tenantId, tenantId);
  assert.equal(h.checkoutCalls[0].planId, 'pro');
  assert.equal(h.checkoutCalls[0].priceId, 'price_pro_monthly');
  assert.equal(h.checkoutCalls[0].customerId, 'cus_mock_1');
  assert.equal(h.checkoutCalls[0].successUrl, 'http://localhost:3000/billing?success=true');

  // 4. Redirecting back / calling GET /billing MUST NOT grant Pro plan before webhook!
  const billingAfterCheckout = await fetch(`${h.baseUrl}/billing`, {
    headers: { Authorization: `Bearer ${ownerTok}` },
  });
  assert.equal(billingAfterCheckout.status, 200);
  const billingJson = (await billingAfterCheckout.json()) as {
    plan: { id: string };
    subscription: { stripe_customer_id: string | null };
  };
  assert.equal(billingJson.plan.id, 'free');
  assert.equal(billingJson.subscription.stripe_customer_id, 'cus_mock_1');

  // 5. Second checkout reuses existing stripe_customer_id without creating duplicate customers
  await fetch(`${h.baseUrl}/billing/checkout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({ plan_id: 'enterprise' }),
  });
  assert.equal(h.customerCalls.length, 1);
  assert.equal(h.checkoutCalls[1].customerId, 'cus_mock_1');

  // 6. Owner opens Customer Portal -> receives hosted portal_url
  const portalRes = await fetch(`${h.baseUrl}/billing/portal`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({}),
  });
  assert.equal(portalRes.status, 200);
  const portalJson = (await portalRes.json()) as { portal_url: string };
  assert.match(portalJson.portal_url, /^https:\/\/billing\.stripe\.test/);
  assert.equal(h.portalCalls[0].customerId, 'cus_mock_1');
});

test('verifyStripeWebhookSignature validates HMAC-SHA256 signatures and rejects tampering/replay', () => {
  const secret = 'whsec_test_secret_12345';
  const now = 1_700_000_000;
  const payload = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed', data: { object: {} } });
  const sig = createHmac('sha256', secret).update(`${now}.${payload}`).digest('hex');

  const parsed = verifyStripeWebhookSignature(payload, `t=${now},v1=${sig}`, secret, 300, now + 10);
  assert.equal(parsed.id, 'evt_1');

  // Tampered payload rejected
  assert.throws(
    () => verifyStripeWebhookSignature(`${payload} `, `t=${now},v1=${sig}`, secret, 300, now + 10),
    /signature/i,
  );

  // Expired timestamp rejected
  assert.throws(
    () => verifyStripeWebhookSignature(payload, `t=${now},v1=${sig}`, secret, 300, now + 400),
    /tolerance/i,
  );
});
