import http from 'k6/http';
import { check } from 'k6';
import { Counter, Rate } from 'k6/metrics';

/**
 * Multi-Tenant B2B SaaS Platform — k6 Concurrency & Load Test
 *
 * Environment variables:
 *   BASE_URL            Target API base URL (default: http://localhost:3001)
 *   FREE_TENANT_KEY     API key or Bearer token for Tenant A (Free tier, 60 req/min)
 *   SECOND_TENANT_KEY   API key or Bearer token for Tenant B (isolated tenant)
 *   WORKLOAD_API_KEY    API key with `projects:read` + `projects:write` for sustained 80/20 load
 *
 * Usage:
 *   k6 run -e BASE_URL=http://localhost:3001 \
 *          -e FREE_TENANT_KEY=org_live_... \
 *          -e SECOND_TENANT_KEY=org_live_... \
 *          -e WORKLOAD_API_KEY=org_live_... \
 *          load-tests/k6_load_test.js
 */

const BASE_URL = __ENV.BASE_URL || 'http://localhost:3001';
const FREE_TENANT_KEY = __ENV.FREE_TENANT_KEY || '';
const SECOND_TENANT_KEY = __ENV.SECOND_TENANT_KEY || '';
const WORKLOAD_API_KEY = __ENV.WORKLOAD_API_KEY || '';

const burstOk200 = new Counter('burst_tenant_a_200');
const burstThrottled429 = new Counter('burst_tenant_a_429');
const tenantBThrottled429 = new Counter('burst_tenant_b_429');
const non429Errors = new Rate('non_429_error_rate');

export const options = {
  scenarios: {
    // 1a. Fire 200 concurrent requests in 5s against a 60 req/min Free-tier tenant
    rate_limit_burst_tenant_a: {
      executor: 'constant-arrival-rate',
      rate: 40,
      timeUnit: '1s',
      duration: '5s',
      preAllocatedVUs: 20,
      maxVUs: 50,
      exec: 'burstTenantA',
    },
    // 1b. Concurrent second tenant must experience zero throttling during Tenant A's burst
    concurrent_tenant_b_isolation: {
      executor: 'constant-arrival-rate',
      rate: 6,
      timeUnit: '1s',
      duration: '5s',
      preAllocatedVUs: 4,
      maxVUs: 10,
      exec: 'steadyTenantB',
    },
    // 2. Sustained 80% GET /projects + 20% POST /projects workload using API keys
    sustained_mixed_workload: {
      executor: 'constant-vus',
      vus: 15,
      duration: '15s',
      startTime: '6s',
      exec: 'mixedApiKeyWorkload',
    },
  },
  thresholds: {
    burst_tenant_a_200: ['count>=58', 'count<=62'],
    burst_tenant_a_429: ['count>=138'],
    burst_tenant_b_429: ['count==0'],
    non_429_error_rate: ['rate<0.01'],
    'http_req_duration{scenario:sustained_mixed_workload}': ['p(95)<250'],
  },
};

function authHeaders(secret) {
  return {
    'X-API-Key': secret,
    'Content-Type': 'application/json',
  };
}

export function burstTenantA() {
  const res = http.get(`${BASE_URL}/projects`, {
    headers: authHeaders(FREE_TENANT_KEY),
  });
  if (res.status === 200) {
    burstOk200.add(1);
    non429Errors.add(0);
  } else if (res.status === 429) {
    burstThrottled429.add(1);
    non429Errors.add(0);
  } else {
    non429Errors.add(1);
  }

  check(res, {
    'burst status is 200 or 429': (r) => r.status === 200 || r.status === 429,
    'has X-RateLimit-Limit header': (r) => Boolean(r.headers['X-Ratelimit-Limit'] || r.headers['X-RateLimit-Limit']),
    'has X-RateLimit-Remaining header': (r) =>
      r.headers['X-Ratelimit-Remaining'] !== undefined || r.headers['X-RateLimit-Remaining'] !== undefined,
    '429 includes Retry-After': (r) =>
      r.status !== 429 || Boolean(r.headers['Retry-After'] || r.headers['retry-after']),
  });
}

export function steadyTenantB() {
  const res = http.get(`${BASE_URL}/projects`, {
    headers: authHeaders(SECOND_TENANT_KEY),
  });
  if (res.status === 429) {
    tenantBThrottled429.add(1);
  }
  non429Errors.add(res.status >= 400 && res.status !== 429 ? 1 : 0);
  check(res, {
    'Tenant B receives 200 unaffected by Tenant A burst': (r) => r.status === 200,
  });
}

export function mixedApiKeyWorkload() {
  const isWrite = Math.random() < 0.2;
  const res = isWrite
    ? http.post(
        `${BASE_URL}/projects`,
        JSON.stringify({ name: `k6-proj-${__VU}-${__ITER}` }),
        { headers: authHeaders(WORKLOAD_API_KEY) },
      )
    : http.get(`${BASE_URL}/projects`, {
        headers: authHeaders(WORKLOAD_API_KEY),
      });

  non429Errors.add(res.status >= 400 && res.status !== 429 ? 1 : 0);
  check(res, {
    'mixed workload succeeds (200/201)': (r) => r.status === 200 || r.status === 201,
  });
}
