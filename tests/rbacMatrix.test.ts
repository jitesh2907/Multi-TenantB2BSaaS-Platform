import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { signAccessToken, type MembershipRole } from '../src/auth/jwt.ts';
import {
  canChangeMemberRole,
  canDeleteProject,
  hasPermission,
  type Permission,
} from '../src/auth/rbac.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuthService } from '../src/services/authService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuthRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';

const TEST_SECRET = 'rbac-test-secret-at-least-32-characters-long';

async function createRbacHarness() {
  const config = loadConfig({
    JWT_SECRET: TEST_SECRET,
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const authRepo = new InMemoryAuthRepository();
  const projectRepo = new InMemoryProjectRepository();
  const redis = new InMemoryRedisClient();
  const sessionStore = new RedisSessionStore(redis, config.refreshTokenTtlSeconds);
  const authService = new AuthService({
    authRepo,
    sessionStore,
    config,
    argon2Options: { memory: 4096, passes: 1, parallelism: 1 },
  });
  const tenantService = new TenantService({ authRepo, sessionStore, config });
  const memberService = new MemberService({ authRepo, config });

  const server: Server = createServer(
    createRequestHandler({ authService, tenantService, memberService, projectRepo, config }),
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    authRepo,
    projectRepo,
    issueToken: (userId: string, tenantId: string, role: MembershipRole) =>
      signAccessToken({ user_id: userId, tenant_id: tenantId, role }, TEST_SECRET, 900),
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Central RBAC permission matrix matches every role/capability rule', () => {
  const expected: Record<Permission, Record<MembershipRole, boolean>> = {
    'projects:read': { owner: true, admin: true, member: true, viewer: true },
    'projects:write_own': { owner: true, admin: true, member: true, viewer: false },
    'projects:delete_any': { owner: true, admin: true, member: false, viewer: false },
    'members:invite': { owner: true, admin: true, member: false, viewer: false },
    'members:update_basic_role': { owner: true, admin: true, member: false, viewer: false },
    'members:manage_admin_or_owner': { owner: true, admin: false, member: false, viewer: false },
    'audit_logs:read': { owner: true, admin: true, member: false, viewer: false },
    'api_keys:manage': { owner: true, admin: true, member: false, viewer: false },
    'org:manage': { owner: true, admin: false, member: false, viewer: false },
  };

  for (const [permission, matrix] of Object.entries(expected) as Array<
    [Permission, Record<MembershipRole, boolean>]
  >) {
    for (const [role, allowed] of Object.entries(matrix) as Array<[MembershipRole, boolean]>) {
      assert.equal(
        hasPermission(role, permission),
        allowed,
        `Mismatch for role=${role}, permission=${permission}`,
      );
    }
  }

  // Own vs any project deletion
  assert.equal(canDeleteProject('viewer', 'u1', 'u1'), false);
  assert.equal(canDeleteProject('member', 'u1', 'u1'), true);
  assert.equal(canDeleteProject('member', 'u1', 'u2'), false);
  assert.equal(canDeleteProject('admin', 'u1', 'u2'), true);
  assert.equal(canDeleteProject('owner', 'u1', 'u2'), true);

  // Role change rules
  assert.equal(canChangeMemberRole('admin', 'member', 'viewer'), true);
  assert.equal(canChangeMemberRole('admin', 'viewer', 'member'), true);
  assert.equal(canChangeMemberRole('admin', 'member', 'admin'), false);
  assert.equal(canChangeMemberRole('admin', 'admin', 'member'), false);
  assert.equal(canChangeMemberRole('owner', 'member', 'admin'), true);
  assert.equal(canChangeMemberRole('owner', 'admin', 'member'), true);
});

test('HTTP routes enforce 4-role RBAC matrix and project ownership rules', async (t) => {
  const h = await createRbacHarness();
  t.after(() => h.close());

  // Seed 4 users in one organization: owner, admin, member, viewer
  const ownerAcct = await h.authRepo.createAccountWithTenant({
    email: 'owner@org.test',
    passwordHash: 'hash',
    fullName: 'Owner User',
    tenantName: 'RBAC Org',
    tenantSlug: 'rbac-org',
  });
  const tenantId = ownerAcct.tenant.id;

  const adminAcct = await h.authRepo.createAccountWithTenant({
    email: 'admin@org.test',
    passwordHash: 'hash',
    fullName: 'Admin User',
    tenantName: 'Admin Personal',
    tenantSlug: 'admin-personal',
  });
  const memberAcct = await h.authRepo.createAccountWithTenant({
    email: 'member@org.test',
    passwordHash: 'hash',
    fullName: 'Member User',
    tenantName: 'Member Personal',
    tenantSlug: 'member-personal',
  });
  const viewerAcct = await h.authRepo.createAccountWithTenant({
    email: 'viewer@org.test',
    passwordHash: 'hash',
    fullName: 'Viewer User',
    tenantName: 'Viewer Personal',
    tenantSlug: 'viewer-personal',
  });

  h.authRepo.addMembershipSync(adminAcct.user.id, tenantId, 'admin');
  const memberMembership = h.authRepo.addMembershipSync(memberAcct.user.id, tenantId, 'member');
  h.authRepo.addMembershipSync(viewerAcct.user.id, tenantId, 'viewer');

  const ownerTok = h.issueToken(ownerAcct.user.id, tenantId, 'owner');
  const adminTok = h.issueToken(adminAcct.user.id, tenantId, 'admin');
  const memberTok = h.issueToken(memberAcct.user.id, tenantId, 'member');
  const viewerTok = h.issueToken(viewerAcct.user.id, tenantId, 'viewer');

  // 1. Viewer can read projects (200) but cannot create (403)
  assert.equal(
    (await fetch(`${h.baseUrl}/projects`, { headers: { Authorization: `Bearer ${viewerTok}` } }))
      .status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerTok}` },
        body: JSON.stringify({ name: 'Viewer Attempt' }),
      })
    ).status,
    403,
  );

  // 2. Owner and Member each create a project
  const ownerProjRes = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({ name: 'Owner Project' }),
  });
  assert.equal(ownerProjRes.status, 201);
  const { project: ownerProj } = (await ownerProjRes.json()) as { project: { id: string } };

  const memberProjRes = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${memberTok}` },
    body: JSON.stringify({ name: 'Member Project' }),
  });
  assert.equal(memberProjRes.status, 201);
  const { project: memberProj } = (await memberProjRes.json()) as { project: { id: string } };

  // 3. Member cannot delete Owner's project (403), CAN edit/delete own project (200)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects/${ownerProj.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${memberTok}` },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects/${memberProj.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${memberTok}` },
        body: JSON.stringify({ name: 'Member Project Updated' }),
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects/${memberProj.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${memberTok}` },
      })
    ).status,
    200,
  );

  // 4. Admin can delete Owner's project (200)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects/${ownerProj.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminTok}` },
      })
    ).status,
    200,
  );

  // 5. Role changes: Admin can change Member <-> Viewer (200), cannot promote to Admin (403)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/members/${memberMembership.id}/role`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTok}` },
        body: JSON.stringify({ role: 'viewer' }),
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/members/${memberMembership.id}/role`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminTok}` },
        body: JSON.stringify({ role: 'admin' }),
      })
    ).status,
    403,
  );

  // Owner CAN promote to Admin (200)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/members/${memberMembership.id}/role`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
        body: JSON.stringify({ role: 'admin' }),
      })
    ).status,
    200,
  );

  // 6. Audit logs: Owner & Admin (200), Member & Viewer (403)
  assert.equal(
    (await fetch(`${h.baseUrl}/audit-logs`, { headers: { Authorization: `Bearer ${ownerTok}` } }))
      .status,
    200,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/audit-logs`, { headers: { Authorization: `Bearer ${adminTok}` } }))
      .status,
    200,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/audit-logs`, { headers: { Authorization: `Bearer ${memberTok}` } }))
      .status,
    403,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/audit-logs`, { headers: { Authorization: `Bearer ${viewerTok}` } }))
      .status,
    403,
  );

  // 7. Delete organization: Admin/Member/Viewer (403), Owner (200)
  assert.equal(
    (
      await fetch(`${h.baseUrl}/tenants`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminTok}` },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await fetch(`${h.baseUrl}/tenants`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${ownerTok}` },
      })
    ).status,
    200,
  );
});

test('Sole owner cannot leave or demote self until transferring ownership to another member', async (t) => {
  const h = await createRbacHarness();
  t.after(() => h.close());

  const ownerAcct = await h.authRepo.createAccountWithTenant({
    email: 'sole-owner@org.test',
    passwordHash: 'hash',
    fullName: 'Sole Owner',
    tenantName: 'Last Owner Org',
    tenantSlug: 'last-owner-org',
  });
  const tenantId = ownerAcct.tenant.id;

  const successorAcct = await h.authRepo.createAccountWithTenant({
    email: 'successor@org.test',
    passwordHash: 'hash',
    fullName: 'Successor Admin',
    tenantName: 'Successor Personal',
    tenantSlug: 'successor-personal',
  });
  h.authRepo.addMembershipSync(successorAcct.user.id, tenantId, 'admin');

  const ownerTok = h.issueToken(ownerAcct.user.id, tenantId, 'owner');

  // 1. Sole owner trying to demote self -> 409 Conflict
  const selfDemoteRes = await fetch(`${h.baseUrl}/members/${ownerAcct.membership.id}/role`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({ role: 'admin' }),
  });
  assert.equal(selfDemoteRes.status, 409);

  // 2. Sole owner trying to leave org -> 409 Conflict
  const selfLeaveRes = await fetch(`${h.baseUrl}/members/${ownerAcct.membership.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${ownerTok}` },
  });
  assert.equal(selfLeaveRes.status, 409);

  // 3. Transfer ownership to successor -> 200, caller becomes 'admin', successor becomes 'owner'
  const transferRes = await fetch(`${h.baseUrl}/tenants/transfer-ownership`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerTok}` },
    body: JSON.stringify({ target_user_id: successorAcct.user.id }),
  });
  assert.equal(transferRes.status, 200);
  const transferJson = (await transferRes.json()) as {
    access_token: string;
    previous_owner: { role: string };
    new_owner: { role: string };
  };
  assert.equal(transferJson.previous_owner.role, 'admin');
  assert.equal(transferJson.new_owner.role, 'owner');

  // 4. Former owner (now admin) CAN now leave the organization -> 200
  const postTransferLeaveRes = await fetch(`${h.baseUrl}/members/${ownerAcct.membership.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${transferJson.access_token}` },
  });
  assert.equal(postTransferLeaveRes.status, 200);
});
