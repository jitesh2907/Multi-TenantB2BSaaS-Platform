import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { hashApiKey } from '../src/auth/apiKey.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { apiKeyAuthCacheKey, ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryApiKeyRepository,
  InMemoryAuditLogRepository,
  InMemoryAuthRepository,
  InMemoryInvitationRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { PostgresApiKeyRepository } from '../src/stores/postgresRepositories.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { DbPool } from '../src/stores/types.ts';

async function createApiKeyHarness() {
  let currentMs = 1_700_000_000_000;
  const nowMs = () => currentMs;
  const nowSeconds = () => Math.floor(currentMs / 1000);

  const config = loadConfig({
    JWT_SECRET: 'apikey-test-secret-at-least-32-characters-long',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const authRepo = new InMemoryAuthRepository();
  const projectRepo = new InMemoryProjectRepository();
  const invitationRepo = new InMemoryInvitationRepository(authRepo, nowMs);
  const auditRepo = new InMemoryAuditLogRepository(nowMs);
  const apiKeyRepo = new InMemoryApiKeyRepository(authRepo, nowMs);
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
    mailer: { async sendInvite() {} },
    config,
    nowMs,
  });

  let touchCalls = 0;
  const origTouch = apiKeyRepo.touchLastUsed.bind(apiKeyRepo);
  apiKeyRepo.touchLastUsed = async (id, usedAt) => {
    touchCalls += 1;
    return origTouch(id, usedAt);
  };

  const apiKeyService = new ApiKeyService({
    apiKeyRepo,
    redis,
    auditService,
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
    authRepo,
    apiKeyRepo,
    redis,
    getTouchCalls: () => touchCalls,
    advanceMs: (delta: number) => {
      currentMs += delta;
    },
    nowMs,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('API key generation format, show-once rule, and masked listing', async (t) => {
  const h = await createApiKeyHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'owner@keys.io',
      password: 'Password#2026',
      full_name: 'Key Owner',
      tenant_name: 'Keys Org',
      tenant_slug: 'keys-org',
    }),
  });
  const owner = (await regOwner.json()) as { access_token: string };

  // Create live key
  const createRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({
      name: 'CI Pipeline Key',
      scopes: ['projects:read', 'projects:write'],
      environment: 'live',
    }),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as {
    plaintext_key: string;
    api_key: {
      id: string;
      name: string;
      key_prefix: string;
      masked_key: string;
      scopes: string[];
    };
  };

  assert.match(created.plaintext_key, /^org_live_[A-Za-z0-9_-]{43}$/);
  assert.equal(created.api_key.key_prefix, created.plaintext_key.slice(0, 14));
  assert.equal(created.api_key.masked_key, `${created.api_key.key_prefix}••••••••`);
  assert.equal('key_hash' in created.api_key, false);

  // Stored record in repository contains only SHA-256 hash
  assert.equal(h.apiKeyRepo.keys.length, 1);
  assert.equal(h.apiKeyRepo.keys[0].key_hash, hashApiKey(created.plaintext_key));

  // GET /api-keys never returns plaintext_key or key_hash
  const listRes = await fetch(`${h.baseUrl}/api-keys`, {
    headers: { Authorization: `Bearer ${owner.access_token}` },
  });
  assert.equal(listRes.status, 200);
  const listJson = (await listRes.json()) as { api_keys: Array<Record<string, unknown>> };
  assert.equal(listJson.api_keys.length, 1);
  assert.equal(listJson.api_keys[0].status, 'active');
  assert.equal(listJson.api_keys[0].masked_key, `${created.api_key.key_prefix}••••••••`);
  assert.equal('plaintext_key' in listJson.api_keys[0], false);
  assert.equal('key_hash' in listJson.api_keys[0], false);
});

test('API key auth supports Bearer/X-API-Key, enforces scopes + RBAC + RLS, and rejects expired/revoked keys', async (t) => {
  const h = await createApiKeyHarness();
  t.after(() => h.close());

  // Org A owner + project
  const regA = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'a@keys.io',
      password: 'Password#2026',
      full_name: 'Owner A',
      tenant_name: 'Org A',
      tenant_slug: 'org-a',
    }),
  });
  const ownerA = (await regA.json()) as {
    access_token: string;
    user: { id: string };
    active_tenant: { id: string };
  };

  await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerA.access_token}` },
    body: JSON.stringify({ name: 'Org A Project' }),
  });

  // Org B owner + project (to verify tenant isolation)
  const regB = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'b@keys.io',
      password: 'Password#2026',
      full_name: 'Owner B',
      tenant_name: 'Org B',
      tenant_slug: 'org-b',
    }),
  });
  const ownerB = (await regB.json()) as { access_token: string };
  await fetch(`${h.baseUrl}/projects`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerB.access_token}` },
    body: JSON.stringify({ name: 'Org B Secret Project' }),
  });

  // Create read-only test key for Org A
  const readKeyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerA.access_token}` },
    body: JSON.stringify({
      name: 'Read Only Key',
      scopes: ['projects:read'],
      environment: 'test',
    }),
  });
  const readKey = (await readKeyRes.json()) as {
    plaintext_key: string;
    api_key: { id: string };
  };
  assert.match(readKey.plaintext_key, /^org_test_/);

  // 1. Authorization: Bearer org_test_... succeeds on GET /projects and sees ONLY Org A
  const getProjectsBearer = await fetch(`${h.baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${readKey.plaintext_key}` },
  });
  assert.equal(getProjectsBearer.status, 200);
  const projJson = (await getProjectsBearer.json()) as {
    tenant_id: string;
    projects: Array<{ name: string }>;
  };
  assert.equal(projJson.tenant_id, ownerA.active_tenant.id);
  assert.equal(projJson.projects.length, 1);
  assert.equal(projJson.projects[0].name, 'Org A Project');

  // 2. X-API-Key header also works
  const getProjectsHeader = await fetch(`${h.baseUrl}/projects`, {
    headers: { 'X-API-Key': readKey.plaintext_key },
  });
  assert.equal(getProjectsHeader.status, 200);

  // 3. Read-only key fails with 403 on POST /projects, GET /audit-logs, and /tenants
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': readKey.plaintext_key },
        body: JSON.stringify({ name: 'Should Fail 403' }),
      })
    ).status,
    403,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/audit-logs`, { headers: { 'X-API-Key': readKey.plaintext_key } }))
      .status,
    403,
  );
  assert.equal(
    (await fetch(`${h.baseUrl}/tenants`, { headers: { 'X-API-Key': readKey.plaintext_key } }))
      .status,
    403,
  );

  // 4. Write-scoped key succeeds on POST /projects (201)
  const writeKeyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerA.access_token}` },
    body: JSON.stringify({
      name: 'CI Write Key',
      scopes: ['projects:read', 'projects:write'],
    }),
  });
  const writeKey = (await writeKeyRes.json()) as { plaintext_key: string; api_key: { id: string } };
  assert.equal(
    (
      await fetch(`${h.baseUrl}/projects`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': writeKey.plaintext_key },
        body: JSON.stringify({ name: 'CI Created Project' }),
      })
    ).status,
    201,
  );

  // 5. Revoking key immediately clears Redis auth cache and rejects subsequent requests (401)
  const readKeyCacheKey = apiKeyAuthCacheKey(hashApiKey(readKey.plaintext_key));
  assert.notEqual(await h.redis.get(readKeyCacheKey), null);

  const revokeRes = await fetch(`${h.baseUrl}/api-keys/${readKey.api_key.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${ownerA.access_token}` },
  });
  assert.equal(revokeRes.status, 200);
  const revokeJson = (await revokeRes.json()) as { api_key: { status: string } };
  assert.equal(revokeJson.api_key.status, 'revoked');
  assert.equal(await h.redis.get(readKeyCacheKey), null);

  assert.equal(
    (await fetch(`${h.baseUrl}/projects`, { headers: { 'X-API-Key': readKey.plaintext_key } }))
      .status,
    401,
  );

  // 6. Expired key is rejected (401)
  const expIso = new Date(h.nowMs() + 10_000).toISOString();
  const expKeyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerA.access_token}` },
    body: JSON.stringify({
      name: 'Short Key',
      scopes: ['projects:read'],
      expires_at: expIso,
    }),
  });
  const expKey = (await expKeyRes.json()) as { plaintext_key: string };
  assert.equal(
    (await fetch(`${h.baseUrl}/projects`, { headers: { 'X-API-Key': expKey.plaintext_key } }))
      .status,
    200,
  );

  h.advanceMs(15_000);
  assert.equal(
    (await fetch(`${h.baseUrl}/projects`, { headers: { 'X-API-Key': expKey.plaintext_key } }))
      .status,
    401,
  );
});

test('API key last_used_at updates are debounced via Redis (at most once per 60 seconds)', async (t) => {
  const h = await createApiKeyHarness();
  t.after(() => h.close());

  const regOwner = await fetch(`${h.baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'debounce@keys.io',
      password: 'Password#2026',
      full_name: 'Debounce Owner',
    }),
  });
  const owner = (await regOwner.json()) as { access_token: string };

  const keyRes = await fetch(`${h.baseUrl}/api-keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${owner.access_token}` },
    body: JSON.stringify({ name: 'High Throughput Key', scopes: ['projects:read'] }),
  });
  const { plaintext_key } = (await keyRes.json()) as { plaintext_key: string };

  assert.equal(h.getTouchCalls(), 0);

  // 5 rapid API calls within 10s -> only 1 DB write for last_used_at
  for (let i = 0; i < 5; i += 1) {
    const res = await fetch(`${h.baseUrl}/projects`, {
      headers: { 'X-API-Key': plaintext_key },
    });
    assert.equal(res.status, 200);
    h.advanceMs(2_000);
  }
  assert.equal(h.getTouchCalls(), 1);

  // Advance past 60-second Redis debounce window -> next call updates last_used_at again
  h.advanceMs(60_000);
  const resAfterWindow = await fetch(`${h.baseUrl}/projects`, {
    headers: { 'X-API-Key': plaintext_key },
  });
  assert.equal(resAfterWindow.status, 200);
  assert.equal(h.getTouchCalls(), 2);
});

test('PostgresApiKeyRepository uses read-only authenticate_api_key_by_hash and separate touch_api_key_last_used', async () => {
  const queries: string[] = [];
  const mockPool: DbPool = {
    async query<T>(sql: string) {
      queries.push(sql.replace(/\s+/g, ' ').trim());
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      throw new Error('Not expected for authenticateByHash/touchLastUsed');
    },
  };

  const repo = new PostgresApiKeyRepository(mockPool);
  await repo.authenticateByHash('a'.repeat(64));
  await repo.touchLastUsed('11111111-1111-4111-8111-111111111111');

  assert.deepEqual(queries, [
    'SELECT id, tenant_id, created_by, scopes, creator_role, expires_at FROM authenticate_api_key_by_hash($1)',
    'SELECT touch_api_key_last_used($1::uuid)',
  ]);
});
