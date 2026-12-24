import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService, type InviteEmailMessage } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

async function createPhase2Harness() {
  let currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'phase2-endpoints-secret-at-least-32-chars',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const sentEmails: InviteEmailMessage[] = [];
  const authRepo = new InMemoryAuthRepository();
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
  const memberService = new MemberService({
    authRepo,
    sessionStore,
    auditService,
    config,
    nowSeconds,
  });
  const invitationService = new InvitationService({
    invitationRepo,
    authRepo,
    sessionStore,
    auditService,
    mailer: {
      async sendInvite(msg) {
        sentEmails.push(msg);
      },
    },
    config,
    nowMs,
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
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
    advanceMs: (delta: number) => {
      currentMs += delta;
    },
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Phase 2 endpoints: /members, DELETE /members/:id revokes Redis refresh tokens, DELETE /invitations/:id, and GET /invitations', async (t) => {
  const h = await createPhase2Harness();
  t.after(() => h.close());

  // 1. Register Owner (Org A) and Member candidate
  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@p2.io',
      password: 'Password#2026',
      full_name: 'Owner P2',
      tenant_name: 'Phase 2 Org',
      tenant_slug: 'phase-2-org',
    }),
  });
  const owner = (await regOwner.json()) as { access_token: string; user: { id: string } };
  const ownerCookie = regOwner.headers.get('set-cookie')?.split(';')[0] ?? '';

  const regBob = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'bob@p2.io',
      password: 'Password#2026',
      full_name: 'Bob P2',
    }),
  });
  const bob = (await regBob.json()) as { access_token: string; user: { id: string } };
  const bobCookie = regBob.headers.get('set-cookie')?.split(';')[0] ?? '';

  // 2. Invite Bob (accept), Carol (revoke via DELETE /invitations/:id), Dave (let expire)
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'bob@p2.io', role: 'member' }),
  });
  const bobToken = new URL(h.sentEmails[0].inviteUrl).searchParams.get('token')!;

  const acceptBob = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bob.access_token}` },
    body: JSON.stringify({ token: bobToken }),
  });
  assert.equal(acceptBob.status, 200);
  const bobAccepted = (await acceptBob.json()) as { access_token: string };

  const invCarolRes = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'carol@p2.io', role: 'viewer' }),
  });
  const { invitation: invCarol } = (await invCarolRes.json()) as { invitation: { id: string } };

  // DELETE /invitations/:id revokes Carol's invite
  const delCarolRes = await fetch(`${h.baseUrl}/invitations/${invCarol.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(delCarolRes.status, 200);
  const delCarolJson = (await delCarolRes.json()) as { invitation: { status: string } };
  assert.equal(delCarolJson.invitation.status, 'revoked');

  // Create Dave's invite
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'dave@p2.io', role: 'admin' }),
  });

  // GET /invitations blocked for Member (403)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/invitations`, {
        headers: { Authorization: `Bearer ${bobAccepted.access_token}` },
      })
    ).status,
    403,
  );

  // Advance clock 49 hours -> Dave's invite expires, and refresh Owner's 15m access token
  h.advanceMs(49 * 60 * 60 * 1000);
  const ownerRefreshRes = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: ownerCookie },
  });
  assert.equal(ownerRefreshRes.status, 200);
  const ownerRefreshed = (await ownerRefreshRes.json()) as { access_token: string };
  owner.access_token = ownerRefreshed.access_token;

  const listInvRes = await fetch(`${h.baseUrl}/invitations`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(listInvRes.status, 200);
  const listInvJson = (await listInvRes.json()) as {
    invitations: Array<{ email: string; status: string }>;
  };
  assert.deepEqual(
    listInvJson.invitations.map((i) => ({ email: i.email, status: i.status })),
    [
      { email: 'dave@p2.io', status: 'expired' },
      { email: 'carol@p2.io', status: 'revoked' },
      { email: 'bob@p2.io', status: 'accepted' },
    ],
  );

  // 3. GET /members lists active members with membership id, role, and joined_at
  const membersRes = await fetch(`${h.baseUrl}/members`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(membersRes.status, 200);
  const membersJson = (await membersRes.json()) as {
    members: Array<{ id: string; user_id: string; email: string; role: string; joined_at: string }>;
  };
  assert.equal(membersJson.members.length, 2);
  const bobMember = membersJson.members.find((m) => m.user_id === bob.user.id)!;
  assert.ok(bobMember.id);
  assert.equal(bobMember.role, 'member');
  assert.ok(bobMember.joined_at);

  // 4. PATCH /members/:membership_id/role updates Bob to 'viewer'
  const patchRoleRes = await fetch(`${h.baseUrl}/members/${bobMember.id}/role`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ role: 'viewer' }),
  });
  assert.equal(patchRoleRes.status, 200);

  // 5. DELETE /members/:membership_id removes Bob AND immediately revokes Bob's Redis refresh token
  const removeBobRes = await fetch(`${h.baseUrl}/members/${bobMember.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(removeBobRes.status, 200);

  // Bob's previously valid refresh cookie is immediately rejected (401)
  const bobRefreshAfterRemoval = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: bobCookie },
  });
  assert.equal(bobRefreshAfterRemoval.status, 401);
});

test('Phase 2 audit logs: pagination, filtering by actor_id/action/date range, and CSV export streaming', async (t) => {
  const h = await createPhase2Harness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'audit-owner@p2.io',
      password: 'Password#2026',
      full_name: 'Audit Owner',
      tenant_name: 'Audit Org',
      tenant_slug: 'audit-org',
    }),
  });
  const owner = (await regOwner.json()) as { access_token: string; user: { id: string } };
  const ownerCookie = regOwner.headers.get('set-cookie')?.split(';')[0] ?? '';

  // T0: Create project 1
  const p1Res = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${owner.access_token}`,
      'User-Agent': 'AuditTestAgent/1.0',
    },
    body: JSON.stringify({ name: 'Proj One, "Quoted"' }),
  });
  const { project: p1 } = (await p1Res.json()) as { project: { id: string } };

  h.advanceMs(60_000);
  const midpointIso = new Date(1_700_000_000_000 + 30_000).toISOString();

  // T0 + 60s: Update project 1 & create project 2
  await fetch(`${h.baseUrl}/projects/${p1.id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ name: 'Proj One Renamed' }),
  });
  await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ name: 'Proj Two' }),
  });

  // 1. Paginated query (limit=2, page=1 and page=2)
  const page1Res = await fetch(`${h.baseUrl}/audit-logs?page=1&limit=2`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(page1Res.status, 200);
  const page1 = (await page1Res.json()) as {
    total: number;
    has_more: boolean;
    audit_logs: Array<{ action: string }>;
  };
  assert.equal(page1.total, 3);
  assert.equal(page1.has_more, true);
  assert.equal(page1.audit_logs.length, 2);

  const page2Res = await fetch(`${h.baseUrl}/audit-logs?page=2&limit=2`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  const page2 = (await page2Res.json()) as {
    has_more: boolean;
    audit_logs: Array<{ action: string }>;
  };
  assert.equal(page2.has_more, false);
  assert.equal(page2.audit_logs.length, 1);

  // 2. Filter by action + actor_id + date range
  const filteredRes = await fetch(
    `${h.baseUrl}/audit-logs?actor_id=${owner.user.id}&action=project.created&from=${encodeURIComponent(midpointIso)}`,
    { headers: { Authorization: `Bearer ${owner.access_token}` } },
  );
  assert.equal(filteredRes.status, 200);
  const filtered = (await filteredRes.json()) as {
    total: number;
    audit_logs: Array<{ action: string; metadata: { after?: { name?: string } } }>;
  };
  assert.equal(filtered.total, 1);
  assert.equal(filtered.audit_logs[0].metadata.after?.name, 'Proj Two');

  // 3. CSV export streams downloadable CSV with RFC 4180 escaping and filters applied
  const exportAllRes = await fetch(`${h.baseUrl}/audit-logs/export`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(exportAllRes.status, 200);
  assert.match(exportAllRes.headers.get('content-type') ?? '', /^text\/csv/);
  assert.match(exportAllRes.headers.get('content-disposition') ?? '', /attachment; filename="audit-logs-/);

  const csvBody = await exportAllRes.text();
  const lines = csvBody.trim().split('\n');
  assert.equal(lines.length, 4); // 1 header + 3 log rows
  assert.match(lines[0], /^id,tenant_id,actor_id,action,target_type,target_id,metadata,ip_address,user_agent,created_at$/);
  assert.match(csvBody, /project\.created/);
  assert.match(csvBody, /project\.updated/);

  // Filtered CSV export
  const exportFilteredRes = await fetch(
    `${h.baseUrl}/audit-logs/export?action=project.updated`,
    { headers: { Authorization: `Bearer ${owner.access_token}` } },
  );
  const filteredCsvLines = (await exportFilteredRes.text()).trim().split('\n');
  assert.equal(filteredCsvLines.length, 2); // header + 1 matching row
  assert.match(filteredCsvLines[1], /project\.updated/);
});
