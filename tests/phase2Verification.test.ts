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
import { PostgresAuditLogRepository } from '../src/stores/postgresRepositories.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { DbClient, DbPool } from '../src/stores/types.ts';

async function createVerificationHarness() {
  const config = loadConfig({
    JWT_SECRET: 'phase2-verify-secret-at-least-32-characters',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const sentEmails: InviteEmailMessage[] = [];
  const authRepo = new InMemoryAuthRepository();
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
    mailer: {
      async sendInvite(msg) {
        sentEmails.push(msg);
      },
    },
    config,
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
    }),
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    sentEmails,
    invitationRepo,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Phase 2 verification checklist: Viewer 403s, email mismatch, double/expired accept, and role-change audit diff', async (t) => {
  const h = await createVerificationHarness();
  t.after(() => h.close());

  // Setup Owner in Org A
  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@verify.io',
      password: 'Password#2026',
      full_name: 'Owner Verify',
      tenant_name: 'Verify Org',
      tenant_slug: 'verify-org',
    }),
  });
  const owner = (await regOwner.json()) as {
    access_token: string;
    user: { id: string };
    active_tenant: { id: string };
  };

  // Invite Viewer -> register Viewer -> accept -> log in directly as Viewer into Org A
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'viewer@verify.io', role: 'viewer' }),
  });
  const viewerToken = new URL(h.sentEmails[0].inviteUrl).searchParams.get('token')!;

  const regViewer = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'viewer@verify.io',
      password: 'Password#2026',
      full_name: 'Viewer Verify',
    }),
  });
  const viewerReg = (await regViewer.json()) as { access_token: string };
  await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${viewerReg.access_token}`,
    },
    body: JSON.stringify({ token: viewerToken }),
  });

  const viewerLoginRes = await fetch(`${h.baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'viewer@verify.io',
      password: 'Password#2026',
      tenant_id: owner.active_tenant.id,
    }),
  });
  assert.equal(viewerLoginRes.status, 200);
  const viewerLogin = (await viewerLoginRes.json()) as {
    access_token: string;
    active_tenant: { role: string };
  };
  assert.equal(viewerLogin.active_tenant.role, 'viewer');

  // 1. Viewer calling POST /projects and POST /invitations -> 403 Forbidden
  const viewerCreateProj = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${viewerLogin.access_token}`,
    },
    body: JSON.stringify({ name: 'Should Fail' }),
  });
  assert.equal(viewerCreateProj.status, 403);

  const viewerCreateInvite = await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${viewerLogin.access_token}`,
    },
    body: JSON.stringify({ email: 'sneaky@verify.io', role: 'admin' }),
  });
  assert.equal(viewerCreateInvite.status, 403);

  // 2. Accept invite while logged in as a DIFFERENT email -> 403 rejection
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'intended@verify.io', role: 'member' }),
  });
  const intendedToken = new URL(h.sentEmails[1].inviteUrl).searchParams.get('token')!;

  const wrongEmailAccept = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${viewerLogin.access_token}`,
    },
    body: JSON.stringify({ token: intendedToken }),
  });
  assert.equal(wrongEmailAccept.status, 403);

  // 3a. Accept intended invite cleanly, then try accepting the SAME link twice -> 404
  const regIntended = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'intended@verify.io',
      password: 'Password#2026',
      full_name: 'Intended Member',
    }),
  });
  const intended = (await regIntended.json()) as { access_token: string; user: { id: string } };

  const firstAccept = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${intended.access_token}`,
    },
    body: JSON.stringify({ token: intendedToken }),
  });
  assert.equal(firstAccept.status, 200);

  const secondAccept = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${intended.access_token}`,
    },
    body: JSON.stringify({ token: intendedToken }),
  });
  assert.equal(secondAccept.status, 404);

  // 3b. Manually set expires_at in the past -> accepting fails cleanly (404)
  await fetch(`${h.baseUrl}/invitations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ email: 'late@verify.io', role: 'viewer' }),
  });
  const lateToken = new URL(h.sentEmails[2].inviteUrl).searchParams.get('token')!;
  const lateRecord = h.invitationRepo.invitations.find((i) => i.email === 'late@verify.io')!;
  lateRecord.expires_at = new Date(Date.now() - 60_000); // 1 minute in the past

  const regLate = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'late@verify.io',
      password: 'Password#2026',
      full_name: 'Late User',
    }),
  });
  const lateUser = (await regLate.json()) as { access_token: string };

  const expiredAccept = await fetch(`${h.baseUrl}/invitations/accept`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${lateUser.access_token}`,
    },
    body: JSON.stringify({ token: lateToken }),
  });
  assert.equal(expiredAccept.status, 404);

  // 4. Change member's role -> verify audit_logs recorded actor, target, and exact before -> after diff
  const membersRes = await fetch(`${h.baseUrl}/members`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  const membersJson = (await membersRes.json()) as {
    members: Array<{ id: string; user_id: string; role: string }>;
  };
  const intendedMember = membersJson.members.find((m) => m.user_id === intended.user.id)!;
  assert.equal(intendedMember.role, 'member');

  const roleUpdateRes = await fetch(`${h.baseUrl}/members/${intendedMember.id}/role`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ role: 'admin' }),
  });
  assert.equal(roleUpdateRes.status, 200);

  const auditRes = await fetch(`${h.baseUrl}/audit-logs?action=member.role_updated`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(auditRes.status, 200);
  const auditJson = (await auditRes.json()) as {
    audit_logs: Array<{
      actor_id: string;
      action: string;
      target_type: string;
      target_id: string;
      metadata: { before?: { role?: string }; after?: { role?: string }; user_id?: string };
    }>;
  };
  assert.equal(auditJson.audit_logs.length, 1);
  const entry = auditJson.audit_logs[0];
  assert.equal(entry.actor_id, owner.user.id);
  assert.equal(entry.action, 'member.role_updated');
  assert.equal(entry.target_type, 'membership');
  assert.equal(entry.target_id, intendedMember.id);
  assert.equal(entry.metadata.before?.role, 'member');
  assert.equal(entry.metadata.after?.role, 'admin');
});

test('PostgresAuditLogRepository only issues INSERT/SELECT (never UPDATE/DELETE)', async () => {
  const statements: string[] = [];
  const mockClient: DbClient = {
    async query<T>(sql: string) {
      const clean = sql.replace(/\s+/g, ' ').trim();
      statements.push(clean);
      if (clean.startsWith('SELECT COUNT')) {
        return { rows: [{ total: '0' }] as unknown as T[], rowCount: 1 };
      }
      return { rows: [] as T[], rowCount: 0 };
    },
    release() {},
  };
  const mockPool: DbPool = {
    async query() {
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return mockClient;
    },
  };

  const repo = new PostgresAuditLogRepository(mockPool);
  await repo.append({
    tenantId: '11111111-1111-4111-8111-111111111111',
    actorId: '22222222-2222-4222-8222-222222222222',
    action: 'member.role_updated',
    targetType: 'membership',
    targetId: '33333333-3333-4333-8333-333333333333',
    metadata: { before: { role: 'member' }, after: { role: 'admin' } },
  });
  await repo.listPaginated(
    '11111111-1111-4111-8111-111111111111',
    { action: 'member.role_updated' },
    { page: 1, limit: 10 },
  );

  for (const stmt of statements) {
    assert.equal(/^\s*(UPDATE|DELETE|TRUNCATE)\b/i.test(stmt), false);
  }
});
