import assert from 'node:assert/strict';
import test from 'node:test';
import { runLoadBenchmark } from '../scripts/runLoadBenchmark.ts';

test('Concurrency & Load Benchmark: rate limiter burst accuracy, mixed 80/20 API key throughput, and DB pool / Redis TTL stability', async () => {
  const report = await runLoadBenchmark({
    workloadRequests: 500,
    virtualUsers: 16,
    poolMaxConnections: 4,
  });

  // 1. Rate limiter burst: 60 allowed, 140 throttled (429), accurate headers, Tenant B untouched
  assert.equal(report.burst.tenantARequests, 200);
  assert.equal(report.burst.tenantA200, 60);
  assert.equal(report.burst.tenantA429, 140);
  assert.equal(report.burst.tenantAOtherErrors, 0);
  assert.equal(report.burst.tenantAMissingHeaders, 0);
  assert.equal(report.burst.tenantB200, 30);
  assert.equal(report.burst.tenantB429, 0);

  // 2. Sustained 80% GET / 20% POST workload: zero non-429 errors, measured RPS & percentiles
  assert.equal(report.workload.totalRequests, 500);
  assert.equal(report.workload.readRequests, 400);
  assert.equal(report.workload.writeRequests, 100);
  assert.equal(report.workload.non429Errors, 0);
  assert.equal(report.workload.non429ErrorRate, 0);
  assert.ok(report.workload.rps > 0);
  assert.ok(report.workload.p50Ms >= 0);
  assert.ok(report.workload.p95Ms >= report.workload.p50Ms);
  assert.ok(report.workload.p99Ms >= report.workload.p95Ms);

  // 3. DB pool stays strictly bounded to maxConnections and Redis TTL / flush drains cleanly
  assert.ok(
    report.stability.poolPeakConcurrentActive <= report.stability.poolMaxConfigured,
    `Expected peak active DB connections <= ${report.stability.poolMaxConfigured}, got ${report.stability.poolPeakConcurrentActive}`,
  );
  assert.equal(report.stability.allPoolSlotsClean, true);
  assert.ok(report.stability.pendingUsageHashesBeforeFlush >= 1);
  assert.equal(report.stability.pendingUsageHashesAfterFlush, 0);
  assert.equal(report.stability.expiredShortTtlCacheKeysRemaining, 0);
  assert.equal(report.stability.tenantASlidingWindowEntriesAfterTtl, 1);
});
