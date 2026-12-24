import { createServer, type Server } from 'node:http';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import type { StripeGateway } from '../src/billing/stripeClient.ts';
import { loadConfig } from '../src/config.ts';
import { createRequestHandler } from '../src/http/app.ts';
import { UsageFlushWorker, UsageMeter } from '../src/metering/usageMeter.ts';
import { TenantRateLimiter } from '../src/rateLimit/rateLimiter.ts';
import { ApiKeyService } from '../src/services/apiKeyService.ts';
import { AuditService } from '../src/services/auditService.ts';
import { AuthService } from '../src/services/authService.ts';
import { BillingService } from '../src/services/billingService.ts';
import { EntitlementsService } from '../src/services/entitlementsService.ts';
import { InvitationService } from '../src/services/invitationService.ts';
import { MemberService } from '../src/services/memberService.ts';
import { TenantService } from '../src/services/tenantService.ts';
import { UsageService } from '../src/services/usageService.ts';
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
import { RedisSessionStore } from '../src/stores/sessionStore.ts';
import { SimulatedPgRlsPool } from '../tests/helpers/simulatedPgRlsPool.ts';

export interface LoadBenchmarkReport {
  burst: {
    tenantARequests: number;
    tenantA200: number;
    tenantA429: number;
    tenantAOtherErrors: number;
    tenantAMissingHeaders: number;
    tenantBRequests: number;
    tenantB200: number;
    tenantB429: number;
    durationMs: number;
  };
  workload: {
    totalRequests: number;
    readRequests: number;
    writeRequests: number;
    virtualUsers: number;
    durationMs: number;
    rps: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    non429ErrorRate: number;
    non429Errors: number;
  };
  stability: {
    poolMaxConfigured: number;
    poolPeakConcurrentActive: number;
    allPoolSlotsClean: boolean;
    totalDbCheckouts: number;
    pendingUsageHashesBeforeFlush: number;
    pendingUsageHashesAfterFlush: number;
    expiredShortTtlCacheKeysRemaining: number;
    sessionKeysRemaining: number;
    tenantASlidingWindowEntriesAfterTtl: number;
  };
}

function percentile(sorted: number[], pct: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

export async function runLoadBenchmark(options?: {
  workloadRequests?: number;
  virtualUsers?: number;
  poolMaxConnections?: number;
}): Promise<LoadBenchmarkReport> {
  let virtualTimeOffsetMs = 0;
  const realNow = () => Date.now() + virtualTimeOffsetMs;
  const nowSeconds = () => Math.floor(realNow() / 1000);

  const poolMaxConfigured = options?.poolMaxConnections ?? 4;
  const workloadRequests = options?.workloadRequests ?? 600;
  const virtualUsers = options?.virtualUsers ?? 16;

  const config = loadConfig({
    JWT_SECRET: 'load-benchmark-jwt-secret-at-least-32',
    COOKIE_SECURE: 'false',
    COOKIE_SAME_SITE: 'Lax',
    COOKIE_PATH: '/',
  });

  const pool = new SimulatedPgRlsPool({ maxConnections: poolMaxConfigured, nowMs: realNow });
  const redis = new InMemoryRedisClient(realNow);

  const authRepo = new PostgresAuthRepository(pool);
  const projectRepo = new PostgresProjectRepository(pool);
  const invitationRepo = new PostgresInvitationRepository(pool);
  const auditRepo = new PostgresAuditLogRepository(pool);
  const apiKeyRepo = new PostgresApiKeyRepository(pool);
  const usageRepo = new PostgresUsageRepository(pool);
  const billingRepo = new PostgresBillingRepository(pool);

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
  const memberService = new MemberService({ authRepo, sessionStore, auditService, config, nowSeconds });
  const invitationService = new InvitationService({
    invitationRepo,
    authRepo,
    sessionStore,
    auditService,
    mailer: { async sendInvite() {} },
    config,
    nowMs: realNow,
  });
  const apiKeyService = new ApiKeyService({ apiKeyRepo, redis, auditService, nowMs: realNow });
  const entitlementsService = new EntitlementsService({
    billingRepo,
    authRepo,
    projectRepo,
    invitationRepo,
    apiKeyRepo,
    nowMs: realNow,
  });
  const usageMeter = new UsageMeter({ redis, nowMs: realNow });
  const usageService = new UsageService({ usageRepo, authRepo, redis, nowMs: realNow });
  const flushWorker = new UsageFlushWorker({ redis, usageRepo });

  const mockStripe: StripeGateway = {
    async createCustomer() {
      return { id: 'cus_load' };
    },
    async createCheckoutSession() {
      return { id: 'cs_load', url: 'https://checkout.stripe.test/load' };
    },
    async createPortalSession() {
      return { id: 'bps_load', url: 'https://billing.stripe.test/load' };
    },
  };

  const billingService = new BillingService({
    billingRepo,
    authRepo,
    stripe: mockStripe,
    auditService,
    entitlementsService,
    usageService,
    config,
  });
  const rateLimiter = new TenantRateLimiter({
    redis,
    authRepo,
    entitlementsService,
    nowMs: realNow,
  });

  const server: Server = createServer(
    createRequestHandler({
      authService,
      tenantService,
      memberService,
      invitationService,
      auditService,
      apiKeyService,
      billingService,
      rateLimiter,
      usageMeter,
      usageRepo,
      usageService,
      entitlementsService,
      projectRepo,
      config,
      nowSeconds,
    }),
  );

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address !== 'object') {
    throw new Error('Failed to bind benchmark HTTP server.');
  }
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // Seed Tenant A (Free, 60 req/min), Tenant B (Free, 60 req/min), Tenant C (Enterprise API key)
    const registerAndKey = async (slug: string, upgradeToEnterprise = false) => {
      const reg = await fetch(`${baseUrl}/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: `owner-${slug}@load.test`,
          password: 'LoadTestPassword#2026',
          full_name: `Owner ${slug}`,
          tenant_name: `Org ${slug}`,
          tenant_slug: slug,
        }),
      });
      if (reg.status !== 201) throw new Error(`Register ${slug} failed: ${reg.status}`);
      const regBody = (await reg.json()) as {
        access_token: string;
        active_tenant: { id: string };
      };
      if (upgradeToEnterprise) {
        await billingRepo.updateTenantSubscription({
          tenantId: regBody.active_tenant.id,
          planId: 'enterprise',
          subscriptionStatus: 'active',
        });
        await rateLimiter.invalidatePlanCache(regBody.active_tenant.id);
      }
      const keyRes = await fetch(`${baseUrl}/api-keys`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${regBody.access_token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: `Key ${slug}`,
          scopes: ['projects:read', 'projects:write'],
        }),
      });
      if (keyRes.status !== 201) throw new Error(`Create API key ${slug} failed: ${keyRes.status}`);
      const keyBody = (await keyRes.json()) as { plaintext_key: string };
      return {
        tenantId: regBody.active_tenant.id,
        apiKey: keyBody.plaintext_key,
      };
    };

    const tenantA = await registerAndKey('burst-free-a');
    const tenantB = await registerAndKey('burst-free-b');
    const tenantC = await registerAndKey('mixed-ent-c', true);

    // Seed 1 project for Tenant C so reads have data
    await fetch(`${baseUrl}/projects`, {
      method: 'POST',
      headers: { 'X-API-Key': tenantC.apiKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Seed Project' }),
    });

    // Reset any setup rate-limit entries from creating the test API keys so the burst
    // starts from a clean 60-request minute window
    await redis.del(`rl:tenant:${tenantA.tenantId}`, `rl:tenant:${tenantB.tenantId}`);

    // =========================================================================
    // 1. Rate Limiter Accuracy Under Burst (200 reqs across VUs on Tenant A + 30 on Tenant B)
    // =========================================================================
    const burstStart = performance.now();
    let tenantA200 = 0;
    let tenantA429 = 0;
    let tenantAOtherErrors = 0;
    let tenantAMissingHeaders = 0;
    let tenantB200 = 0;
    let tenantB429 = 0;

    const burstA = Array.from({ length: 200 }, (_, idx) =>
      (async () => {
        // Stagger across 10 concurrent virtual-user batches
        if (idx % 20 === 0) await Promise.resolve();
        const res = await fetch(`${baseUrl}/projects`, {
          headers: { 'X-API-Key': tenantA.apiKey },
        });
        await res.text();
        const hasRl =
          res.headers.get('x-ratelimit-limit') === '60' &&
          res.headers.get('x-ratelimit-remaining') !== null &&
          res.headers.get('x-ratelimit-reset') !== null;
        if (!hasRl) tenantAMissingHeaders += 1;
        if (res.status === 200) {
          tenantA200 += 1;
        } else if (res.status === 429) {
          if (!res.headers.get('retry-after')) tenantAMissingHeaders += 1;
          tenantA429 += 1;
        } else {
          tenantAOtherErrors += 1;
        }
      })(),
    );

    const burstB = Array.from({ length: 30 }, () =>
      (async () => {
        const res = await fetch(`${baseUrl}/projects`, {
          headers: { 'X-API-Key': tenantB.apiKey },
        });
        await res.text();
        if (res.status === 200) tenantB200 += 1;
        else if (res.status === 429) tenantB429 += 1;
      })(),
    );

    await Promise.all([...burstA, ...burstB]);
    const burstDurationMs = Number((performance.now() - burstStart).toFixed(2));

    // =========================================================================
    // 2. Sustained Mixed Read/Write API Key Workload (80% GET /projects, 20% POST /projects)
    // =========================================================================
    pool.maxConcurrentActive = 0; // Reset peak gauge for workload measurement
    const latencies: number[] = [];
    let readRequests = 0;
    let writeRequests = 0;
    let non429Errors = 0;
    let nextReqIdx = 0;

    const workloadStart = performance.now();
    const workers = Array.from({ length: virtualUsers }, async (_, vuIdx) => {
      while (true) {
        const idx = nextReqIdx;
        nextReqIdx += 1;
        if (idx >= workloadRequests) break;

        const isWrite = idx % 5 === 0; // Exact 20% writes, 80% reads
        if (isWrite) writeRequests += 1;
        else readRequests += 1;

        const t0 = performance.now();
        const res = isWrite
          ? await fetch(`${baseUrl}/projects`, {
              method: 'POST',
              headers: {
                'X-API-Key': tenantC.apiKey,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify({ name: `Load-${vuIdx}-${idx}` }),
            })
          : await fetch(`${baseUrl}/projects`, {
              headers: { 'X-API-Key': tenantC.apiKey },
            });
        await res.text();
        latencies.push(performance.now() - t0);

        if (res.status >= 400 && res.status !== 429) {
          non429Errors += 1;
        }
      }
    });
    await Promise.all(workers);
    const workloadDurationMs = Math.max(1, performance.now() - workloadStart);

    const sortedLatencies = [...latencies].sort((a, b) => a - b);
    const rps = Number(((workloadRequests / workloadDurationMs) * 1000).toFixed(2));

    // =========================================================================
    // 3. DB Pool & Redis Memory / TTL Stability Verification
    // =========================================================================
    const pendingUsageHashesBeforeFlush = redis.hashes.size;
    await flushWorker.flushOnce();
    const pendingUsageHashesAfterFlush = redis.hashes.size;

    // Advance virtual clock by 65 seconds (> 60s plan/rate-limit window & debounce TTL)
    virtualTimeOffsetMs += 65_000;

    // Probe cached keys to trigger lazy expiration checks & prune window on Tenant A
    for (const key of Array.from(redis.kv.keys())) {
      await redis.get(key);
    }
    const remainingKvKeys = Array.from(redis.kv.keys());
    const expiredShortTtlCacheKeysRemaining = remainingKvKeys.filter(
      (k) => k.startsWith('tenant_plan:') || k.startsWith('api_key:') || k.startsWith('api_key_touch:'),
    ).length;
    const sessionKeysRemaining = remainingKvKeys.length - expiredShortTtlCacheKeysRemaining;

    // Tenant A's sliding-window log prunes expired >60s entries back down to 1 active entry
    await rateLimiter.checkLimit({
      tenantId: tenantA.tenantId,
      method: 'GET',
      path: '/projects',
    });
    const tenantASlidingWindowEntriesAfterTtl =
      redis.zsets.get(`rl:tenant:${tenantA.tenantId}`)?.length ?? 0;

    const allPoolSlotsClean = pool.slots.every(
      (s) => !s.inTransaction && s.localTenantId === null,
    );
    const totalDbCheckouts = pool.slots.reduce((sum, s) => sum + s.acquiredCount, 0);

    return {
      burst: {
        tenantARequests: 200,
        tenantA200,
        tenantA429,
        tenantAOtherErrors,
        tenantAMissingHeaders,
        tenantBRequests: 30,
        tenantB200,
        tenantB429,
        durationMs: burstDurationMs,
      },
      workload: {
        totalRequests: workloadRequests,
        readRequests,
        writeRequests,
        virtualUsers,
        durationMs: Number(workloadDurationMs.toFixed(2)),
        rps,
        p50Ms: percentile(sortedLatencies, 50),
        p95Ms: percentile(sortedLatencies, 95),
        p99Ms: percentile(sortedLatencies, 99),
        non429ErrorRate: Number((non429Errors / Math.max(1, workloadRequests)).toFixed(4)),
        non429Errors,
      },
      stability: {
        poolMaxConfigured,
        poolPeakConcurrentActive: pool.maxConcurrentActive,
        allPoolSlotsClean,
        totalDbCheckouts,
        pendingUsageHashesBeforeFlush,
        pendingUsageHashesAfterFlush,
        expiredShortTtlCacheKeysRemaining,
        sessionKeysRemaining,
        tenantASlidingWindowEntriesAfterTtl,
      },
    };
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const report = await runLoadBenchmark();
  console.log(JSON.stringify(report, null, 2));
}
