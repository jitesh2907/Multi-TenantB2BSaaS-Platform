import assert from 'node:assert/strict';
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
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import { ApiClient } from '../web/src/lib/apiClient.ts';
import type { TenantSummary } from '../web/src/lib/types.ts';
import {
  createAndSwitchOrganization,
  logoutAndClearCache,
  switchOrganization,
  type QueryClientLike,
} from '../web/src/lib/workspaceController.ts';

class SpyQueryClient implements QueryClientLike {
  readonly cache = new Map<string, unknown>();
  readonly events: string[] = [];

  async cancelQueries(): Promise<void> {
    this.events.push('cancelQueries');
  }

  clear(): void {
    this.cache.clear();
    this.events.push('clear');
  }

  async fetchQuery<T>(options: {
    queryKey: readonly unknown[];
    queryFn: () => Promise<T>;
  }): Promise<T> {
    const key = JSON.stringify(options.queryKey);
    this.events.push(`fetchQuery:${key}`);
    const data = await options.queryFn();
    this.cache.set(key, data);
    return data;
  }
}

async function createBackendAndClient() {
  const config = loadConfig({
    JWT_SECRET: 'frontend-test-secret-at-least-32-characters',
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
  const baseUrl = `http://127.0.0.1:${address.port}`;

  // Simple cookie-jar fetch wrapper for Node test environment
  let cookieJar = '';
  const cookieFetch: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    if (cookieJar) {
      headers.set('Cookie', cookieJar);
    }
    const res = await fetch(input, { ...init, headers });
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const pair = setCookie.split(';')[0];
      cookieJar = pair.endsWith('=') ? '' : pair;
    }
    return res;
  };

  return {
    api: new ApiClient({ baseUrl, fetchImpl: cookieFetch }),
    authRepo,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test('Switching orgs immediately calls queryClient.clear() before refetching /projects', async (t) => {
  const { api, authRepo, close } = await createBackendAndClient();
  t.after(() => close());

  const queryClient = new SpyQueryClient();

  // 1. Signup in Org A and create a project in Org A
  const reg = await api.register({
    email: 'ui@acme.io',
    password: 'StrongPassword#2026',
    fullName: 'UI Tester',
    tenantName: 'Org A',
    tenantSlug: 'org-a',
  });
  let activeTenant: TenantSummary = reg.active_tenant;

  await api.createProject({ name: 'Org A Secret Project' });
  const orgAProjects = await queryClient.fetchQuery({
    queryKey: ['projects', activeTenant.id],
    queryFn: () => api.listProjects(),
  });
  assert.equal(orgAProjects.projects.length, 1);
  assert.equal(queryClient.cache.has(JSON.stringify(['projects', activeTenant.id])), true);

  // 2. Add Org B membership
  const orgB = authRepo.createTenantSync('Org B', 'org-b');
  authRepo.addMembershipSync(reg.user.id, orgB.id, 'member');

  queryClient.events.length = 0;

  // 3. Switch to Org B -> cache must be wiped BEFORE Org B's /projects fetch runs
  const switched = await switchOrganization({
    api,
    queryClient,
    targetTenantId: orgB.id,
    onTenantChanged: (next) => {
      activeTenant = next;
    },
  });

  assert.equal(activeTenant.id, orgB.id);
  assert.equal(activeTenant.role, 'member');
  assert.equal(switched.projects.projects.length, 0);

  // Org A cache key was wiped and is gone
  assert.equal(queryClient.cache.has(JSON.stringify(['projects', reg.active_tenant.id])), false);

  // Assert exact ordering: cancelQueries -> clear -> fetchQuery(Org B projects)
  const clearIdx = queryClient.events.indexOf('clear');
  const fetchBIdx = queryClient.events.indexOf(
    `fetchQuery:${JSON.stringify(['projects', orgB.id])}`,
  );
  assert.ok(clearIdx >= 0);
  assert.ok(fetchBIdx > clearIdx, 'queryClient.clear() must happen before refetching Org B projects');

  // 4. "+ Create Organization" creates Org C, clears cache, switches, and loads empty projects
  const created = await createAndSwitchOrganization({
    api,
    queryClient,
    name: 'Org C',
    slug: 'org-c',
    onTenantChanged: (next) => {
      activeTenant = next;
    },
  });
  assert.equal(activeTenant.slug, 'org-c');
  assert.equal(activeTenant.role, 'owner');
  assert.equal(created.projects.projects.length, 0);
  assert.equal(queryClient.cache.has(JSON.stringify(['projects', orgB.id])), false);

  // 5. Logout revokes session and clears queryClient cache + in-memory token
  await logoutAndClearCache({
    api,
    queryClient,
    onLoggedOut: () => {
      activeTenant = null as unknown as TenantSummary;
    },
  });
  assert.equal(api.getAccessToken(), null);
  assert.equal(queryClient.cache.size, 0);
});

test('ApiClient refreshes expired/missing access token once via HttpOnly cookie on 401', async (t) => {
  const { api, close } = await createBackendAndClient();
  t.after(() => close());

  await api.register({
    email: 'refresh@acme.io',
    password: 'StrongPassword#2026',
    fullName: 'Refresh User',
  });

  // Simulate page reload or expired in-memory access token while refresh cookie remains valid
  api.setAccessToken('invalid.jwt.token');
  const tenants = await api.listTenants();
  assert.equal(tenants.tenants.length, 1);
  assert.notEqual(api.getAccessToken(), 'invalid.jwt.token');
});
