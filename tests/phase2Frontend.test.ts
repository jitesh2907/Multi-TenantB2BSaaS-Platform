import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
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
import { ApiClient } from '../web/src/lib/apiClient.ts';
import {
  canEditMemberRole,
  canRemoveMember,
  getAssignableRolesForTarget,
  hasRolePermission,
} from '../web/src/lib/rbac.ts';

async function startHarness() {
  const config = loadConfig({
    JWT_SECRET: 'fe-phase2-secret-at-least-32-characters-long',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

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
    mailer: { async sendInvite() {} },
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
    api: new ApiClient({ baseUrl: `http://127.0.0.1:${address.port}` }),
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Frontend RBAC helper hides/disables role dropdowns and remove buttons accurately', () => {
  // Viewer and Member cannot edit roles or remove other members
  assert.equal(canEditMemberRole('viewer', 'member'), false);
  assert.equal(canEditMemberRole('member', 'viewer'), false);
  assert.equal(canRemoveMember('viewer', 'u1', 'u2', 'member', 1), false);
  assert.equal(canRemoveMember('member', 'u1', 'u2', 'viewer', 1), false);

  // Admin can edit Member/Viewer roles, NOT Admin/Owner, and cannot assign Admin
  assert.equal(canEditMemberRole('admin', 'member'), true);
  assert.equal(canEditMemberRole('admin', 'viewer'), true);
  assert.equal(canEditMemberRole('admin', 'admin'), false);
  assert.equal(canEditMemberRole('admin', 'owner'), false);
  assert.deepEqual(getAssignableRolesForTarget('admin'), ['member', 'viewer']);
  assert.equal(canRemoveMember('admin', 'u1', 'u2', 'member', 1), true);
  assert.equal(canRemoveMember('admin', 'u1', 'u2', 'admin', 1), false);

  // Owner can edit Admin/Member/Viewer and assign Admin/Member/Viewer
  assert.equal(canEditMemberRole('owner', 'admin'), true);
  assert.deepEqual(getAssignableRolesForTarget('owner'), ['admin', 'member', 'viewer']);
  // Sole owner cannot remove self
  assert.equal(canRemoveMember('owner', 'u1', 'u1', 'owner', 1), false);
  // Co-owner CAN leave when ownerCount > 1
  assert.equal(canRemoveMember('owner', 'u1', 'u1', 'owner', 2), true);

  // Audit logs permission
  assert.equal(hasRolePermission('owner', 'audit_logs:read'), true);
  assert.equal(hasRolePermission('admin', 'audit_logs:read'), true);
  assert.equal(hasRolePermission('member', 'audit_logs:read'), false);
  assert.equal(hasRolePermission('viewer', 'audit_logs:read'), false);
});

test('ApiClient Phase 2 methods: invite copy-link helper, members, audit logs, and CSV export', async (t) => {
  const { api, close } = await startHarness();
  t.after(() => close());

  await api.register({
    email: 'owner@fe.io',
    password: 'Password#2026',
    fullName: 'FE Owner',
    tenantName: 'FE Org',
    tenantSlug: 'fe-org',
  });

  await api.createProject({ name: 'Demo Project', description: 'Phase 2 UI' });

  const createdInvite = await api.createInvitation({ email: 'dev@fe.io', role: 'admin' });
  assert.ok(createdInvite.invite_url?.includes('/invite?token='));

  const invites = await api.listInvitations();
  assert.equal(invites.invitations.length, 1);
  assert.equal(invites.invitations[0].status, 'pending');

  const resent = await api.resendInvitation(createdInvite.invitation.id);
  assert.ok(resent.invite_url?.includes('/invite?token='));
  assert.notEqual(resent.invite_url, createdInvite.invite_url);

  const revoked = await api.revokeInvitation(createdInvite.invitation.id);
  assert.equal(revoked.invitation.status, 'revoked');

  const members = await api.listMembers();
  assert.equal(members.members.length, 1);
  assert.equal(members.members[0].role, 'owner');

  const auditPage = await api.listAuditLogs({ page: 1, limit: 10 });
  assert.equal(auditPage.total, 4); // project.created, member.invited, invitation.resent, invitation.revoked

  const csvBlob = await api.downloadAuditLogsCsv({ action: 'member.invited' });
  const csvText = await csvBlob.text();
  const lines = csvText.trim().split('\n');
  assert.equal(lines.length, 2);
  assert.match(lines[1], /member\.invited/);
});
