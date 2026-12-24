import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import test from 'node:test';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { AuthService } from '../src/services/authService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import {
  InMemoryAuthRepository,
  InMemoryProjectRepository,
  InMemoryRedisClient,
} from '../src/stores/inMemoryStores.ts';
import { PostgresProjectRepository } from '../src/stores/postgresRepositories.ts';
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import type { DbClient, DbPool, ProjectRecord } from '../src/stores/types.ts';

async function startTestServer() {
  const config = loadConfig({
    JWT_SECRET: 'cross-tenant-test-secret-at-least-32-chars',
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

  const server: Server = createServer(
    createRequestHandler({ authService, tenantService, projectRepo, config }),
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('User A cannot GET or DELETE User B project ID directly (returns 404), and GET /projects isolates Org A', async (t) => {
  const { baseUrl, close } = await startTestServer();
  t.after(() => close());

  // 1. Create User A (in Org A) + 1 project
  const regA = await fetch(`${baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'usera@orga.io',
      password: 'PasswordA#2026',
      full_name: 'User A',
      tenant_name: 'Org A',
      tenant_slug: 'org-a',
    }),
  });
  assert.equal(regA.status, 201);
  const userA = (await regA.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  const createProjA = await fetch(`${baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${userA.access_token}`,
    },
    body: JSON.stringify({ name: 'Project Alpha', description: 'Belongs to Org A' }),
  });
  assert.equal(createProjA.status, 201);
  const { project: projA } = (await createProjA.json()) as { project: ProjectRecord };

  // 2. Create User B (in Org B) + 1 project
  const regB = await fetch(`${baseUrl}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'userb@orgb.io',
      password: 'PasswordB#2026',
      full_name: 'User B',
      tenant_name: 'Org B',
      tenant_slug: 'org-b',
    }),
  });
  assert.equal(regB.status, 201);
  const userB = (await regB.json()) as {
    access_token: string;
    active_tenant: { id: string };
  };

  const createProjB = await fetch(`${baseUrl}/projects`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${userB.access_token}`,
    },
    body: JSON.stringify({ name: 'Project Beta', description: 'Belongs to Org B' }),
  });
  assert.equal(createProjB.status, 201);
  const { project: projB } = (await createProjB.json()) as { project: ProjectRecord };

  // 3. Using User A's Access Token, attempt to GET User B's project ID directly -> 404
  const getCrossTenant = await fetch(`${baseUrl}/projects/${projB.id}`, {
    headers: { Authorization: `Bearer ${userA.access_token}` },
  });
  assert.equal(getCrossTenant.status, 404);

  // 4. Using User A's Access Token, attempt to DELETE User B's project ID directly -> 404
  const deleteCrossTenant = await fetch(`${baseUrl}/projects/${projB.id}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${userA.access_token}` },
  });
  assert.equal(deleteCrossTenant.status, 404);

  // 5. GET /projects as User A returns ONLY Org A's project
  const listA = await fetch(`${baseUrl}/projects`, {
    headers: { Authorization: `Bearer ${userA.access_token}` },
  });
  assert.equal(listA.status, 200);
  const listAJson = (await listA.json()) as { projects: ProjectRecord[] };
  assert.equal(listAJson.projects.length, 1);
  assert.equal(listAJson.projects[0].id, projA.id);

  // 6. Confirm User B's project still exists intact for User B
  const getOwnB = await fetch(`${baseUrl}/projects/${projB.id}`, {
    headers: { Authorization: `Bearer ${userB.access_token}` },
  });
  assert.equal(getOwnB.status, 200);
  const ownBJson = (await getOwnB.json()) as { project: ProjectRecord };
  assert.equal(ownBJson.project.id, projB.id);
});

test('PostgresProjectRepository omits WHERE tenant_id in SELECT/DELETE and relies solely on RLS set_tenant_context', async () => {
  const orgA = randomUUID();
  const orgB = randomUUID();
  const userA = randomUUID();
  const userB = randomUUID();

  const rows: ProjectRecord[] = [
    {
      id: randomUUID(),
      tenant_id: orgA,
      name: 'Org A Project',
      description: null,
      created_by: userA,
      created_at: new Date(),
    },
    {
      id: randomUUID(),
      tenant_id: orgB,
      name: 'Org B Project',
      description: null,
      created_by: userB,
      created_at: new Date(),
    },
  ];

  const observedSql: string[] = [];

  const rlsSimulatingPool: DbPool = {
    async query() {
      throw new Error('Must execute inside transaction');
    },
    async connect(): Promise<DbClient> {
      let localTenantId: string | null = null;
      return {
        async query<T>(sql: string, params: unknown[] = []) {
          const normalized = sql.replace(/\s+/g, ' ').trim();
          observedSql.push(normalized);

          if (normalized === 'BEGIN' || normalized === 'COMMIT' || normalized === 'ROLLBACK') {
            if (normalized === 'COMMIT' || normalized === 'ROLLBACK') {
              localTenantId = null;
            }
            return { rows: [] as T[], rowCount: 0 };
          }
          if (normalized.startsWith('SELECT set_tenant_context')) {
            localTenantId = String(params[0] ?? '');
            return { rows: [] as T[], rowCount: 1 };
          }
          // Enforce PostgreSQL RLS USING (tenant_id = app_current_tenant_id())
          if (normalized.startsWith('SELECT id, tenant_id, name, description, created_by, created_at FROM projects')) {
            let visible = rows.filter((r) => r.tenant_id === localTenantId);
            if (normalized.includes('WHERE id = $1::uuid')) {
              visible = visible.filter((r) => r.id === params[0]);
            }
            return { rows: visible as unknown as T[], rowCount: visible.length };
          }
          if (normalized.startsWith('DELETE FROM projects WHERE id = $1::uuid')) {
            const idx = rows.findIndex((r) => r.id === params[0] && r.tenant_id === localTenantId);
            if (idx === -1) {
              return { rows: [] as T[], rowCount: 0 };
            }
            const [deleted] = rows.splice(idx, 1);
            return { rows: [{ id: deleted.id }] as unknown as T[], rowCount: 1 };
          }
          throw new Error(`Unexpected SQL: ${normalized}`);
        },
        release() {
          localTenantId = null;
        },
      };
    },
  };

  const repo = new PostgresProjectRepository(rlsSimulatingPool);

  // List as Org A -> returns only Org A's project even though SQL has NO WHERE tenant_id
  const orgAList = await repo.listProjects(orgA);
  assert.equal(orgAList.length, 1);
  assert.equal(orgAList[0].tenant_id, orgA);

  // Request Org B's project ID as Org A -> null (404 at HTTP layer)
  const crossGet = await repo.getProjectById(orgA, rows[1].id);
  assert.equal(crossGet, null);

  // Delete Org B's project ID as Org A -> false (404 at HTTP layer), row preserved
  const crossDelete = await repo.deleteProjectById(orgA, rows[1].id);
  assert.equal(crossDelete, false);
  assert.equal(rows.length, 2);

  // Confirm none of the SELECT/DELETE queries contained a WHERE tenant_id clause
  const projectStatements = observedSql.filter(
    (s) => s.includes('FROM projects') && !s.startsWith('SELECT set_tenant_context'),
  );
  assert.equal(projectStatements.length, 3);
  for (const stmt of projectStatements) {
    assert.equal(
      /tenant_id\s*=/.test(stmt),
      false,
      `Expected query to rely on RLS instead of WHERE tenant_id: ${stmt}`,
    );
  }
});
