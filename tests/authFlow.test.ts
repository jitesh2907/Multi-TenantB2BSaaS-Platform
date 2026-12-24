import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { signAccessToken, verifyAccessToken } from '../src/auth/jwt.ts';
import { hashPassword, verifyPassword } from '../src/auth/password.ts';
import { loadConfig } from '../src/config.ts';
import { withTenantTransaction } from '../src/db/tenantContext.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuthService } from '../src/services/authService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuthRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { hashRefreshToken, RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { DbClient, DbPool } from '../src/stores/types.ts';

const TEST_SECRET = 'test-jwt-secret-at-least-32-characters-long';

function extractCookieValue(setCookieHeader: string | undefined, cookieName: string): string {
  assert.ok(setCookieHeader, 'Expected Set-Cookie header to be present');
  const firstSegment = setCookieHeader.split(';')[0];
  const [name, ...rest] = firstSegment.split('=');
  assert.equal(name, cookieName);
  return decodeURIComponent(rest.join('='));
}

async function createTestHarness() {
  const config = loadConfig({
    JWT_SECRET: TEST_SECRET,
    ACCESS_TOKEN_TTL_SECONDS: '900',
    REFRESH_TOKEN_TTL_SECONDS: '604800',
    COOKIE_SECURE: 'true',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/auth',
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

  const server: Server = createServer(
    createRequestHandler({ authService, tenantService, projectRepo, config }),
  );

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    authRepo,
    projectRepo,
    redis,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Argon2id hashes passwords in PHC format with unique salts and verifies accurately', async () => {
  const hash1 = await hashPassword('CorrectHorseBatteryStaple!');
  const hash2 = await hashPassword('CorrectHorseBatteryStaple!');

  assert.match(hash1, /^\$argon2id\$v=19\$m=65536,t=3,p=1\$[^$]+\$[^$]+$/);
  assert.notEqual(hash1, hash2);
  assert.equal(await verifyPassword('CorrectHorseBatteryStaple!', hash1), true);
  assert.equal(await verifyPassword('WrongPassword!', hash1), false);
});

test('JWT Access Token embeds user_id, tenant_id, role with 15-min TTL and rejects tampering', () => {
  const now = 1_700_000_000;
  const token = signAccessToken(
    {
      user_id: 'user-1',
      tenant_id: 'tenant-a',
      role: 'owner',
      sid: 'sess-1',
    },
    TEST_SECRET,
    900,
    now,
  );

  const claims = verifyAccessToken(token, TEST_SECRET, now + 100);
  assert.equal(claims.user_id, 'user-1');
  assert.equal(claims.tenant_id, 'tenant-a');
  assert.equal(claims.role, 'owner');
  assert.equal(claims.exp - claims.iat, 900);

  assert.throws(() => verifyAccessToken(token, TEST_SECRET, now + 900), /expired/i);

  const [h, p, s] = token.split('.');
  const fakePayload = Buffer.from(
    JSON.stringify({ ...claims, tenant_id: 'tenant-b' }),
  ).toString('base64url');
  assert.throws(() => verifyAccessToken(`${h}.${fakePayload}.${s}`, TEST_SECRET, now), /signature/i);

  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  assert.throws(() => verifyAccessToken(`${noneHeader}.${p}.`, TEST_SECRET, now), /algorithm/i);
});

test('POST /auth/register auto-creates default personal org + owner membership and supports dual-token refresh/logout', async (t) => {
  const h = await createTestHarness();
  t.after(() => h.close());

  // Register with only email, password, full_name -> default personal org created automatically
  const regRes = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@acme.io',
      password: 'StrongPassword#2026',
      full_name: 'Alice Owner',
    }),
  });
  assert.equal(regRes.status, 201);
  const regCookie = regRes.headers.get('set-cookie') ?? undefined;
  assert.ok(regCookie);
  assert.match(regCookie, /\bHttpOnly\b/);
  assert.match(regCookie, /\bSecure\b/);
  assert.match(regCookie, /\bSameSite=Lax\b/);
  assert.match(regCookie, /\bPath=\/auth\b/);
  assert.match(regCookie, /\bMax-Age=604800\b/);

  const regBody = (await regRes.json()) as {
    access_token: string;
    expires_in: number;
    user: { id: string };
    active_tenant: { id: string; name: string; slug: string; role: string };
  };
  assert.equal(regBody.expires_in, 900);
  assert.equal(regBody.active_tenant.role, 'owner');
  assert.match(regBody.active_tenant.name, /Alice Owner/);
  assert.match(regBody.active_tenant.slug, /^[a-z0-9]+(?:-[a-z0-9]+)*$/);

  const storedUser = await h.authRepo.findUserByEmail('alice@acme.io');
  assert.ok(storedUser);
  assert.ok(storedUser.password_hash.startsWith('$argon2id$'));

  // Login picks user's first org as active and stores hashed refresh token in Redis
  const loginRes = await fetch(`${h.baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'alice@acme.io',
      password: 'StrongPassword#2026',
    }),
  });
  assert.equal(loginRes.status, 200);
  const rawRefresh1 = extractCookieValue(loginRes.headers.get('set-cookie') ?? undefined, 'refresh_token');

  const expectedHash1 = hashRefreshToken(rawRefresh1);
  assert.equal(h.redis.kv.has(`rt:${rawRefresh1}`), false);
  const redisSessionRaw = await h.redis.get(`rt:${expectedHash1}`);
  assert.ok(redisSessionRaw);
  const redisSession = JSON.parse(redisSessionRaw) as {
    sessionId: string;
    userId: string;
    activeTenantId: string;
  };
  assert.equal(redisSession.userId, regBody.user.id);
  assert.equal(redisSession.activeTenantId, regBody.active_tenant.id);

  // Refresh rotates opaque token and invalidates old refresh token
  const refreshRes = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: `refresh_token=${encodeURIComponent(rawRefresh1)}` },
  });
  assert.equal(refreshRes.status, 200);
  const rawRefresh2 = extractCookieValue(refreshRes.headers.get('set-cookie') ?? undefined, 'refresh_token');
  assert.notEqual(rawRefresh2, rawRefresh1);

  const replayRes = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: `refresh_token=${encodeURIComponent(rawRefresh1)}` },
  });
  assert.equal(replayRes.status, 401);

  // Logout deletes refresh token from Redis and clears cookie
  const logoutRes = await fetch(`${h.baseUrl}/auth/logout`, {
    method: 'POST',
    headers: { Cookie: `refresh_token=${encodeURIComponent(rawRefresh2)}` },
  });
  assert.equal(logoutRes.status, 200);
  assert.match(logoutRes.headers.get('set-cookie') ?? '', /\bMax-Age=0\b/);
  assert.equal(await h.redis.get(`rt:${hashRefreshToken(rawRefresh2)}`), null);

  const postLogoutRefresh = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: `refresh_token=${encodeURIComponent(rawRefresh2)}` },
  });
  assert.equal(postLogoutRefresh.status, 401);
});

test('GET /tenants, POST /tenants, POST /tenants/switch, and /projects RLS isolation', async (t) => {
  const h = await createTestHarness();
  t.after(() => h.close());

  // 1. Register user (creates personal Org A as owner)
  const regRes = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'multi@org.io',
      password: 'StrongPassword#2026',
      full_name: 'Multi Org User',
      tenant_name: 'Org Alpha',
      tenant_slug: 'org-alpha',
    }),
  });
  assert.equal(regRes.status, 201);
  const regJson = (await regRes.json()) as {
    access_token: string;
    user: { id: string };
    active_tenant: { id: string; role: string };
  };
  const refreshCookie = extractCookieValue(regRes.headers.get('set-cookie') ?? undefined, 'refresh_token');

  // 2. POST /tenants creates a new org and assigns creator as owner
  const createTenantRes = await fetch(`${h.baseUrl}/tenants`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ name: 'Acme Labs', slug: 'acme-labs' }),
  });
  assert.equal(createTenantRes.status, 201);
  const createTenantJson = (await createTenantRes.json()) as {
    tenant: { id: string; name: string; slug: string; role: string };
  };
  assert.equal(createTenantJson.tenant.slug, 'acme-labs');
  assert.equal(createTenantJson.tenant.role, 'owner');

  // Duplicate slug returns 409; invalid slug returns 400
  const dupSlugRes = await fetch(`${h.baseUrl}/tenants`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ name: 'Dup Labs', slug: 'acme-labs' }),
  });
  assert.equal(dupSlugRes.status, 409);

  const badSlugRes = await fetch(`${h.baseUrl}/tenants`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ name: 'Bad Org', slug: 'Bad Slug!' }),
  });
  assert.equal(badSlugRes.status, 400);

  // Also add Org Beta (member) and Org Gamma (non-member)
  const orgB = h.authRepo.createTenantSync('Org Beta', 'org-beta');
  const orgC = h.authRepo.createTenantSync('Org Gamma', 'org-gamma');
  h.authRepo.addMembershipSync(regJson.user.id, orgB.id, 'member');

  // 3. GET /tenants lists all organizations user belongs to (3 orgs, NOT Org Gamma)
  const listTenantsRes = await fetch(`${h.baseUrl}/tenants`, {
    headers: { Authorization: `Bearer ${regJson.access_token}` },
  });
  assert.equal(listTenantsRes.status, 200);
  const listTenantsJson = (await listTenantsRes.json()) as {
    active_tenant_id: string;
    tenants: Array<{ id: string; slug: string; role: string }>;
  };
  assert.equal(listTenantsJson.active_tenant_id, regJson.active_tenant.id);
  assert.deepEqual(
    listTenantsJson.tenants.map((x) => ({ slug: x.slug, role: x.role })),
    [
      { slug: 'org-alpha', role: 'owner' },
      { slug: 'acme-labs', role: 'owner' },
      { slug: 'org-beta', role: 'member' },
    ],
  );

  // 4. Create project in Org Alpha
  const createProjARes = await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ name: 'Alpha Roadmap', description: 'Org A secret' }),
  });
  assert.equal(createProjARes.status, 201);

  // 5. POST /tenants/switch rejects non-member Org Gamma -> 403
  const forbiddenSwitch = await fetch(`${h.baseUrl}/tenants/switch`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ tenant_id: orgC.id }),
  });
  assert.equal(forbiddenSwitch.status, 403);

  // 6. POST /tenants/switch to Org Beta returns fresh Access Token scoped to Org Beta + role='member'
  const switchRes = await fetch(`${h.baseUrl}/tenants/switch`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.access_token}`,
    },
    body: JSON.stringify({ tenant_id: orgB.id }),
  });
  assert.equal(switchRes.status, 200);
  const switchJson = (await switchRes.json()) as {
    access_token: string;
    active_tenant: { id: string; slug: string; role: string };
  };
  assert.equal(switchJson.active_tenant.id, orgB.id);
  assert.equal(switchJson.active_tenant.role, 'member');

  const orgBClaims = verifyAccessToken(switchJson.access_token, TEST_SECRET);
  assert.equal(orgBClaims.user_id, regJson.user.id);
  assert.equal(orgBClaims.tenant_id, orgB.id);
  assert.equal(orgBClaims.role, 'member');

  // Org Alpha project is invisible under Org Beta token
  const listBRes = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${switchJson.access_token}` },
  });
  assert.equal(listBRes.status, 200);
  const listBJson = (await listBRes.json()) as { tenant_id: string; projects: unknown[] };
  assert.equal(listBJson.tenant_id, orgB.id);
  assert.equal(listBJson.projects.length, 0);

  // Refresh after switch preserves Org Beta context
  const refreshAfterSwitch = await fetch(`${h.baseUrl}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: `refresh_token=${encodeURIComponent(refreshCookie)}` },
  });
  assert.equal(refreshAfterSwitch.status, 200);
  const refreshJson = (await refreshAfterSwitch.json()) as { access_token: string };
  const refreshedClaims = verifyAccessToken(refreshJson.access_token, TEST_SECRET);
  assert.equal(refreshedClaims.tenant_id, orgB.id);
  assert.equal(refreshedClaims.role, 'member');
});

test('withTenantTransaction runs BEGIN, set_tenant_context, COMMIT/ROLLBACK, and releases client', async () => {
  const executed: Array<{ sql: string; params?: unknown[] }> = [];
  let released = false;

  const mockClient: DbClient = {
    async query(sql, params) {
      executed.push({ sql, params });
      return { rows: [], rowCount: 0 };
    },
    release() {
      released = true;
    },
  };

  const mockPool: DbPool = {
    async query() {
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      return mockClient;
    },
  };

  const tenantId = '11111111-1111-4111-8111-111111111111';
  const result = await withTenantTransaction(mockPool, tenantId, async (tx) => {
    await tx.query('SELECT * FROM projects');
    return 'ok';
  });

  assert.equal(result, 'ok');
  assert.equal(released, true);
  assert.deepEqual(executed, [
    { sql: 'BEGIN', params: undefined },
    { sql: 'SELECT set_tenant_context($1::uuid)', params: [tenantId] },
    { sql: 'SELECT * FROM projects', params: undefined },
    { sql: 'COMMIT', params: undefined },
  ]);

  executed.length = 0;
  released = false;
  await assert.rejects(
    () =>
      withTenantTransaction(mockPool, tenantId, async () => {
        throw new Error('boom');
      }),
    /boom/,
  );
  assert.equal(released, true);
  assert.deepEqual(executed, [
    { sql: 'BEGIN', params: undefined },
    { sql: 'SELECT set_tenant_context($1::uuid)', params: [tenantId] },
    { sql: 'ROLLBACK', params: undefined },
  ]);
});
