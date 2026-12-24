import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { resolveApiRewriteDestination } from '../web/src/lib/apiRewrite.ts';
import { loadConfig } from '../src/config.ts';
import type { RuntimeStores } from '../src/runtime/createRuntimeDeps.ts';
import { InMemoryRedisClient } from '../src/stores/inMemoryStores.ts';
import {
  PostgresApiKeyRepository,
  PostgresAuditLogRepository,
  PostgresAuthRepository,
  PostgresBillingRepository,
  PostgresInvitationRepository,
  PostgresProjectRepository,
  PostgresUsageRepository,
} from '../src/stores/postgresRepositories.ts';
import { seedDemoData } from '../scripts/seed.ts';
import { SimulatedPgRlsPool } from './helpers/simulatedPgRlsPool.ts';

test('seedDemoData creates Acme Corp (Pro, 4 roles) and Indie Studio (Free) idempotently with projects, audit logs, and usage', async () => {
  const pool = new SimulatedPgRlsPool({ maxConnections: 4 });
  const redis = new InMemoryRedisClient();
  const stores: RuntimeStores = {
    mode: 'postgres+redis',
    authRepo: new PostgresAuthRepository(pool),
    projectRepo: new PostgresProjectRepository(pool),
    invitationRepo: new PostgresInvitationRepository(pool),
    auditRepo: new PostgresAuditLogRepository(pool),
    apiKeyRepo: new PostgresApiKeyRepository(pool),
    usageRepo: new PostgresUsageRepository(pool),
    billingRepo: new PostgresBillingRepository(pool),
    redis,
    close: async () => {},
  };

  const config = loadConfig({
    JWT_SECRET: 'seed-test-jwt-secret-at-least-32-chars',
    COOKIE_SECURE: 'false',
  });

  const firstRun = await seedDemoData(stores, { config, fastHashForTests: true });

  assert.equal(firstRun.acmeMembersCount, 4);
  assert.equal(firstRun.indieMembersCount, 2);
  assert.equal(firstRun.acmeProjectsCount, 3);
  assert.equal(firstRun.indieProjectsCount, 2);
  assert.ok(firstRun.acmeApiKeyPrefix?.startsWith('org_live_'));

  // Acme Corp has Pro plan + all 4 RBAC roles
  const acmeBilling = await stores.billingRepo.getTenantBilling(firstRun.acmeTenantId);
  assert.equal(acmeBilling?.plan.id, 'pro');
  const acmeMembers = await stores.authRepo.listTenantMembers(firstRun.acmeTenantId);
  assert.deepEqual(
    acmeMembers.map((m) => m.role).sort(),
    ['admin', 'member', 'owner', 'viewer'],
  );

  // Indie Studio has Free plan + 2 roles
  const indieBilling = await stores.billingRepo.getTenantBilling(firstRun.indieTenantId);
  assert.equal(indieBilling?.plan.id, 'free');

  // Pending invitation + audit history + usage history are seeded
  const acmeInvites = await stores.invitationRepo.listInvitations(firstRun.acmeTenantId);
  assert.ok(acmeInvites.some((i) => i.email === 'eve@acme.io' && i.status === 'pending'));

  const acmeLogs = await stores.auditRepo.listPaginated(
    firstRun.acmeTenantId,
    {},
    { page: 1, limit: 50 },
  );
  assert.ok(acmeLogs.total >= 5);
  assert.ok(acmeLogs.items.some((l) => l.action === 'billing.plan_changed'));

  const acmeUsage = await stores.usageRepo.listUsage(firstRun.acmeTenantId);
  assert.ok(acmeUsage.length >= 12);

  // Running seed a second time is completely idempotent
  const secondRun = await seedDemoData(stores, { config, fastHashForTests: true });
  assert.equal(secondRun.acmeTenantId, firstRun.acmeTenantId);
  assert.equal(secondRun.indieTenantId, firstRun.indieTenantId);
  assert.equal(secondRun.acmeMembersCount, 4);
  assert.equal(secondRun.acmeProjectsCount, 3);
  assert.equal(secondRun.indieProjectsCount, 2);
});

test('Reproducible packaging files (.gitignore, .env.example, docker-compose.yml, README, CI workflow) satisfy release checklist', () => {
  const gitignore = readFileSync('.gitignore', 'utf8');
  assert.match(gitignore, /^\.env$/m);
  assert.match(gitignore, /^\.env\.\*$/m);
  assert.match(gitignore, /^!\.env\.example$/m);
  assert.match(gitignore, /\*\.key/);
  assert.match(gitignore, /node_modules\//);
  assert.match(gitignore, /\.vercel\//);

  const webVercel = JSON.parse(readFileSync('web/vercel.json', 'utf8')) as {
    framework?: string;
    outputDirectory?: string;
  };
  assert.equal(webVercel.framework, 'nextjs');
  assert.equal(webVercel.outputDirectory, '.next');

  // Next.js rewrite normalization safely handles empty, quoted, schemeless, and valid URLs
  assert.equal(resolveApiRewriteDestination('', 'production'), null);
  assert.equal(resolveApiRewriteDestination('<ADD_URL>', 'production'), null);
  assert.equal(resolveApiRewriteDestination('', 'development'), 'http://localhost:3001');
  assert.equal(
    resolveApiRewriteDestination('my-api.onrender.com/', 'production'),
    'https://my-api.onrender.com',
  );
  assert.equal(
    resolveApiRewriteDestination('"https://api.example.com/"', 'production'),
    'https://api.example.com',
  );

  const envExample = readFileSync('.env.example', 'utf8');
  assert.match(envExample, /DATABASE_URL=postgres:\/\/app_user:/);
  assert.match(envExample, /REDIS_URL=redis:\/\//);
  assert.match(envExample, /STRIPE_WEBHOOK_SECRET=/);

  const compose = readFileSync('docker-compose.yml', 'utf8');
  for (const service of ['postgres:', 'redis:', 'api:', 'worker:', 'web:']) {
    assert.ok(compose.includes(service), `docker-compose.yml missing service ${service}`);
  }
  assert.match(compose, /00_bootstrap\.sh/);
  assert.match(compose, /postgres:\/\/app_user:/);

  const bootstrap = readFileSync('db/init/00_bootstrap.sh', 'utf8');
  assert.equal(bootstrap.includes('\r'), false, '00_bootstrap.sh must use LF line endings');

  const readme = readFileSync('README.md', 'utf8');
  assert.match(readme, /actions\/workflows\/ci\.yml\/badge\.svg/);
  assert.match(readme, /```mermaid/);
  assert.match(readme, /DemoPassword#2026/);
  assert.match(readme, /alice@acme\.io/);

  const ci = readFileSync('.github/workflows/ci.yml', 'utf8');
  assert.match(ci, /postgres:17/);
  assert.match(ci, /redis:7/);
  assert.match(ci, /npm run lint/);
  assert.match(ci, /tsc --noEmit/);
  assert.match(ci, /npm test/);
  assert.match(ci, /verify_security_pentest\.sql/);
});
