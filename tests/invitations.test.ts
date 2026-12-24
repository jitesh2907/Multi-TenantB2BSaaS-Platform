import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { verifyAccessToken } from '../src/auth/jwt.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuthService } from '../src/services/authService.ts';
import {
  hashInviteToken,
  InvitationService,
  type InviteEmailMessage,
  type InviteMailer,
} from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuthRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import { ApiClient } from '../web/src/lib/apiClient.ts';
import type { TenantSummary } from '../web/src/lib/types.ts';
import {
  acceptInvitationAndSwitch,
  type QueryClientLike,
} from '../web/src/lib/workspaceController.ts';

const TEST_SECRET = 'invite-test-secret-at-least-32-characters-long';

function extractTokenFromInviteUrl(inviteUrl: string): string {
  const url = new URL(inviteUrl);
  const token = url.searchParams.get('token');
  assert.ok(token, 'Expected token query param on invite URL');
  return token;
}

async function createInviteHarness() {
  let currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: TEST_SECRET,
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
    APP_BASE_URL: 'http://localhost:3000',
  });

  const sentEmails: InviteEmailMessage[] = [];
  const mailer: InviteMailer = {
    async sendInvite(msg) {
      sentEmails.push(msg);
    },
  };

  const authRepo = new InMemoryAuthRepository();
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo);
  const redis = new InMemoryRedisClient(nowMs);
  const sessionStore = new RedisSessionStore(redis, config.refreshTokenTtlSeconds);

  const authService = new AuthService({
    authRepo,
    sessionStore,
    config,
    argon2Options: { memory: 4096, passes: 1, parallelism: 1 },
    nowSeconds,
  });
  const tenantService = new TenantService({ authRepo, sessionStore, config, nowSeconds });
  const memberService = new MemberService({ authRepo, config, nowSeconds });
  const invitationService = new InvitationService({
    invitationRepo,
    authRepo,
    sessionStore,
    mailer,
    config,
    nowMs,
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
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
    sentEmails,
    authRepo,
    invitationRepo,
    nowSeconds,
    advanceTimeMs: (deltaMs: number) => {
      currentMs += deltaMs;
    },
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Create invite stores only SHA-256 hash, blocks owner/duplicate/existing-member invites, and previews publicly', async (t) => {
  const h = await createInviteHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@acme.io',
      password: 'Password#2026',
      full_name: 'Owner',
      tenant_name: 'Acme Inc',
      tenant_slug: 'acme-inc',
    }),
  });
  const ownerJson = (await regOwner.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  // 1. Direct invite as 'owner' must be rejected (400)
  const ownerInviteRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'someone@acme.io', role: 'owner' }),
  });
  assert.equal(ownerInviteRes.status, 400);

  // 2. Inviting an already-active member must be rejected (409)
  const selfInviteRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'OWNER@ACME.IO', role: 'admin' }),
  });
  assert.equal(selfInviteRes.status, 409);

  // 3. Valid invite creates SHA-256 hashed record and dispatches /invite?token=...
  const createRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: '  Teammate@Acme.IO ', role: 'admin' }),
  });
  assert.equal(createRes.status, 201);
  const createBody = (await createRes.json()) as { invitation: Record<string, unknown> };
  assert.equal(createBody.invitation.email, 'teammate@acme.io');
  assert.equal(createBody.invitation.role, 'admin');
  assert.equal('token_hash' in createBody.invitation, false);

  assert.equal(h.sentEmails.length, 1);
  const rawToken = extractTokenFromInviteUrl(h.sentEmails[0].inviteUrl);
  assert.equal(h.invitationRepo.invitations[0].token_hash, hashInviteToken(rawToken));
  assert.notEqual(h.invitationRepo.invitations[0].token_hash, rawToken);

  // 4. Duplicate pending invite for same email rejected (409)
  const dupRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'teammate@acme.io', role: 'member' }),
  });
  assert.equal(dupRes.status, 409);

  // 5. Public preview returns minimal info (org name + role + email) without member list
  const previewRes = await fetch(
    `${h.baseUrl}/invitations/preview?token=${encodeURIComponent(rawToken)}`,
  );
  assert.equal(previewRes.status, 200);
  const previewJson = (await previewRes.json()) as Record<string, unknown>;
  assert.equal(previewJson.tenant_name, 'Acme Inc');
  assert.equal(previewJson.role, 'admin');
  assert.equal(previewJson.invited_email, 'teammate@acme.io');
  assert.equal('members' in previewJson, false);

  // 6. Expired invite (>48h) fails preview (404)
  h.advanceTimeMs(48 * 60 * 60 * 1000 + 1000);
  const expiredPreviewRes = await fetch(
    `${h.baseUrl}/invitations/preview?token=${encodeURIComponent(rawToken)}`,
  );
  assert.equal(expiredPreviewRes.status, 404);
});

test('Existing user acceptance checks email match, grants membership, and switches active token', async (t) => {
  const h = await createInviteHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@acme.io',
      password: 'Password#2026',
      full_name: 'Owner',
      tenant_name: 'Acme Inc',
      tenant_slug: 'acme-inc',
    }),
  });
  const ownerJson = (await regOwner.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  // Existing user with separate account + wrong user
  const regBob = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'bob@existing.io',
      password: 'Password#2026',
      full_name: 'Bob Existing',
    }),
  });
  const bobJson = (await regBob.json()) as { access_token: string };
  const bobCookie = regBob.headers.get('set-cookie')?.split(';')[0] ?? '';

  const regMallory = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'mallory@other.io',
      password: 'Password#2026',
      full_name: 'Mallory',
    }),
  });
  const malloryJson = (await regMallory.json()) as { access_token: string };

  // Invite Bob as 'member'
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'bob@existing.io', role: 'member' }),
  });
  const rawToken = extractTokenFromInviteUrl(h.sentEmails[0].inviteUrl);

  // Mallory cannot accept Bob's invitation -> 403
  const mismatchRes = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${malloryJson.access_token}`,
    },
    body: JSON.stringify({ token: rawToken }),
  });
  assert.equal(mismatchRes.status, 403);

  // Bob accepts invitation -> 200, gets Access Token stamped with Acme Inc + 'member'
  const acceptRes = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bobJson.access_token}`,
    },
    body: JSON.stringify({ token: rawToken }),
  });
  assert.equal(acceptRes.status, 200);
  const acceptJson = (await acceptRes.json()) as {
    access_token: string;
    active_tenant: { id: string; role: string };
  };
  assert.equal(acceptJson.active_tenant.id, ownerJson.active_tenant.id);
  assert.equal(acceptJson.active_tenant.role, 'member');

  const claims = verifyAccessToken(acceptJson.access_token, TEST_SECRET, h.nowSeconds());
  assert.equal(claims.tenant_id, ownerJson.active_tenant.id);
  assert.equal(claims.role, 'member');

  // Refresh keeps Bob in Acme Inc
  const refreshRes = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: bobCookie },
  });
  assert.equal(refreshRes.status, 200);
  const refreshed = (await refreshRes.json()) as { active_tenant: { id: string; role: string } };
  assert.equal(refreshed.active_tenant.id, ownerJson.active_tenant.id);
  assert.equal(refreshed.active_tenant.role, 'member');

  // Re-accepting used invite fails (404)
  const reuseRes = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bobJson.access_token}`,
    },
    body: JSON.stringify({ token: rawToken }),
  });
  assert.equal(reuseRes.status, 404);
});

test('Revoke invalidates pending invite and Resend rotates token hash invalidating old token', async (t) => {
  const h = await createInviteHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@acme.io',
      password: 'Password#2026',
      full_name: 'Owner',
      tenant_name: 'Acme Inc',
      tenant_slug: 'acme-inc',
    }),
  });
  const ownerJson = (await regOwner.json()) as { access_token: string };

  // Create invite 1 -> resend -> old token invalid, new token valid
  const inv1Res = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'carol@new.io', role: 'viewer' }),
  });
  const { invitation: inv1 } = (await inv1Res.json()) as { invitation: { id: string } };
  const oldToken = extractTokenFromInviteUrl(h.sentEmails[0].inviteUrl);

  const resendRes = await fetch(`${h.baseUrl}/invitations/${inv1.id}/resend`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${ownerJson.access_token}` },
  });
  assert.equal(resendRes.status, 200);
  const newToken = extractTokenFromInviteUrl(h.sentEmails[1].inviteUrl);
  assert.notEqual(newToken, oldToken);

  assert.equal(
    (await fetch(`${h.baseUrl}/invitations/preview?token=${encodeURIComponent(oldToken)}`)).status,
    404,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/invitations/preview?token=${encodeURIComponent(newToken)}`)).status,
    200,
  );

  // Revoke invite 1 -> newToken becomes invalid too
  const revokeRes = await fetch(`${h.baseUrl}/invitations/${inv1.id}/revoke`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${ownerJson.access_token}` },
  });
  assert.equal(revokeRes.status, 200);
  const revokedBody = (await revokeRes.json()) as { invitation: { status: string } };
  assert.equal(revokedBody.invitation.status, 'revoked');

  assert.equal(
    (await fetch(`${h.baseUrl}/invitations/preview?token=${encodeURIComponent(newToken)}`)).status,
    404,
  );
});

test('New user signup + auto-complete invite acceptance clears query cache and joins invited org', async (t) => {
  const h = await createInviteHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@acme.io',
      password: 'Password#2026',
      full_name: 'Owner',
      tenant_name: 'Acme Inc',
      tenant_slug: 'acme-inc',
    }),
  });
  const ownerJson = (await regOwner.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${ownerJson.access_token}`,
    },
    body: JSON.stringify({ email: 'newbie@acme.io', role: 'admin' }),
  });
  const rawToken = extractTokenFromInviteUrl(h.sentEmails[0].inviteUrl);

  const api = new ApiClient({ baseUrl: h.baseUrl });
  const preview = await api.previewInvitation(rawToken);
  assert.equal(preview.invited_email, 'newbie@acme.io');

  // New user registers with prefilled email, then auto-accepts invite
  await api.register({
    email: preview.invited_email,
    password: 'Password#2026',
    fullName: 'Newbie Admin',
  });

  const events: string[] = [];
  const queryClient: QueryClientLike = {
    clear: () => events.push('clear'),
    fetchQuery: async (opts) => {
      events.push(`fetch:${JSON.stringify(opts.queryKey)}`);
      return opts.queryFn();
    },
  };

  let activeTenant: TenantSummary | null = null;
  await acceptInvitationAndSwitch({
    api,
    queryClient,
    token: rawToken,
    onTenantChanged: (next) => {
      activeTenant = next;
    },
  });

  assert.ok(activeTenant);
  assert.equal((activeTenant as TenantSummary).id, ownerJson.active_tenant.id);
  assert.equal((activeTenant as TenantSummary).role, 'admin');
  assert.equal(events[0], 'clear');
});
