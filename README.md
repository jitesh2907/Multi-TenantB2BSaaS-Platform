# Multi-Tenant B2B SaaS Platform

[![CI Pipeline](https://github.com/jitesh2907/Multi-TenantB2BSaaS-Platform/actions/workflows/ci.yml/badge.svg)](https://github.com/jitesh2907/Multi-TenantB2BSaaS-Platform/actions/workflows/ci.yml)

**Production-grade multi-tenant B2B SaaS core enforcing cryptographic auth, four-role RBAC, atomic Redis rate limiting, metered Stripe billing, and fail-closed PostgreSQL Row-Level Security (RLS) so cross-tenant data leakage is impossible—even if an application `WHERE` clause is omitted.**

> **Live Vercel Frontend:** [https://multi-tenant-b2-b-saa-s-platform.vercel.app/](https://multi-tenant-b2-b-saa-s-platform.vercel.app/) *(connect `API_INTERNAL_URL` to your hosted API/Postgres/Redis backend, or boot the entire full-stack environment locally in 3 commands below)*

---

## System Architecture

```mermaid
flowchart LR
    Client["Client (Next.js App / X-API-Key)"] --> Api["API Server (Node.js HTTP + Middleware)"]
    Api --> Auth["Auth (Argon2id + HS256 JWT + API Keys)"]
    Api --> Guard["RBAC Matrix + Entitlements Caps"]
    Api --> RL["Sliding-Window Rate Limiter"]

    Auth <--> Redis["Redis (Hashed Refresh Tokens + Key Debounce)"]
    RL <--> Redis
    Api --> Meter["Async Usage Buffers (HINCRBY)"]
    Meter --> Redis

    Redis --> Worker["Usage Flush Worker (Lua DRAIN_HASH -> UNNEST)"]
    Worker --> PG["PostgreSQL (RLS Forced via app_user + SET LOCAL)"]
    Api <--> PG

    Stripe["Stripe Webhooks (POST /webhooks/stripe)"] --> Api
    Api --> WebhookDedup["webhook_events (Idempotency) + Evict Plan Cache"]
    WebhookDedup --> PG
```

---

## Quickstart (3 Commands Max)

```bash
git clone https://github.com/jitesh2907/Multi-TenantB2BSaaS-Platform.git && cd Multi-TenantB2BSaaS-Platform
cp .env.example .env
docker compose up --build -d
```

- Frontend UI: `http://localhost:3000` | Backend API: `http://localhost:3001` (`/healthz`)
- Optional demo seed (**Acme Corp — Pro Plan** across all 4 RBAC roles + **Indie Studio — Free Plan**, pre-populated projects, audit diffs, and hourly usage charts; password `DemoPassword#2026`):
  ```bash
  docker compose --profile seed run --rm seed
  ```
  Sign in as `alice@acme.io` (`owner`), `bob@acme.io` (`admin`), `carol@acme.io` (`member`), `dave@acme.io` (`viewer`), or `fiona@indie.studio` (`owner`).

---

## Key Engineering Decisions ("The Why")

1. **PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY` + `SET LOCAL`) over `WHERE tenant_id = ...` alone**
   - Every authenticated request opens a transaction via [`withTenantTransaction`](src/db/tenantContext.ts) calling `set_tenant_context($1::uuid)` (`set_config(..., true)`, identical to `SET LOCAL`). Policies inspect `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`, so pooled connections automatically clear to `NULL` on `COMMIT`/`ROLLBACK` and fail closed (`0` rows returned) between requests.
   - The backend connects exclusively as `app_user` (`NOSUPERUSER`, `NOBYPASSRLS`) and refuses startup in [`createRuntimeStores`](src/runtime/createRuntimeDeps.ts) if a privileged DB role is accidentally configured.

2. **Atomic Redis Lua Scripts for Rate Limiting & Usage Draining**
   - [`SLIDING_WINDOW_LUA_SCRIPT`](src/rateLimit/rateLimiter.ts) performs `ZREMRANGEBYSCORE`, `ZCARD`, and conditional `ZADD` in one atomic Redis round-trip—preventing concurrent worker race conditions across multi-instance deployments while exposing `X-RateLimit-*` and `Retry-After` headers.
   - [`DRAIN_HASH_LUA_SCRIPT`](src/metering/usageMeter.ts) atomically reads and resets `usage:{tenant_id}:{YYYY-MM-DD-HH}` hashes so burst increments added between flush ticks are never dropped or double-counted when bulk-upserted into `usage_records`.

3. **Verified Stripe Webhooks Over Client Redirects**
   - `POST /billing/checkout` attaches `tenant_id` and `plan_id` metadata to Stripe sessions, while redirects back to `/settings/billing?success=true` never mutate entitlements.
   - [`POST /webhooks/stripe`](src/services/webhookService.ts) verifies the raw-body HMAC `Stripe-Signature`, deduplicates `event.id` via primary-key `ON CONFLICT (event_id) DO NOTHING` in `webhook_events`, immediately invalidates `tenant_plan:<id>` in Redis, and handles `canceled`/`past_due` (7-day grace window) without deleting existing tenant data.

4. **Database-Enforced Tamper-Proof Audit Logs (`audit_logs`)**
   - Migration [`003_invitations_and_audit_logs.sql`](db/migrations/003_invitations_and_audit_logs.sql) explicitly revokes `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_logs` from `app_user`, ensuring even a compromised application route cannot erase or alter `billing.*`, `member.*`, `api_key.*`, or `project.*` history.

---

## Benchmark & Security Results

Measured directly via `npm run load:bench` and `npm test` against the Node.js HTTP stack (`createRequestHandler` + `Postgres*Repository` + 4-connection `SimulatedPgRlsPool` + `InMemoryRedisClient`; live PostgreSQL/Redis + `k6`/`Locust` runners are included in [`load-tests/`](load-tests/) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Category | Scenario / Check | Measured Result |
| --- | --- | --- |
| **Rate Limit Burst** | 200 concurrent reqs to Free tenant (`60 req/min`) + 30 concurrent Tenant B reqs | Tenant A: **60** × `200`, **140** × `429` (`X-RateLimit-*` + `Retry-After` on all); Tenant B: **30** × `200`, **0** throttled (`344.15 ms`) |
| **Throughput & Latency** | Sustained 80% `GET /projects` / 20% `POST /projects` via `X-API-Key` (16 VUs, 600 reqs) | **887 RPS** \| **p50: 17.11 ms** \| **p95: 23.62 ms** \| **p99: 26.37 ms** \| **0%** non-429 errors |
| **Pool & Redis Stability** | `maxConnections: 4` pool + `+65s` TTL expiration + `UsageFlushWorker.flushOnce()` | Peak active DB conns: **2 / 4** (`1,086` checkouts, `0` leaked contexts); **0** short-TTL keys remaining; **3 → 0** pending hashes |
| **IDOR Matrix** | 28 cross-tenant probes (Tenant A JWT & API key + Tenant B UUIDs in path/query/body) | **28 / 28** rejected with `403` or `404` — **0** `200 OK` leaks ([`securityPenTest.test.ts`](tests/securityPenTest.test.ts)) |
| **RLS & Pool Hygiene** | Raw `SELECT * FROM projects` (no `WHERE tenant_id`) + 40 interleaved ops w/ rollbacks (`max: 2`) | **0** cross-tenant rows leaked; **0** rows visible when tenant context unset |
| **Test & Lint Suite** | `npm run lint` & `npm test` (`node --test tests/*.test.ts`) | **74 files** linted cleanly; **52 / 52 tests passing** |

---

## Architecture & API Reference

### Database Migrations (`db/migrations/`)

| Migration | Purpose |
| --- | --- |
| [`001_initial_schema.sql`](db/migrations/001_initial_schema.sql) | `app_current_tenant_id()`, `users`, `tenants`, `memberships`, `projects` (forced RLS) |
| [`002_rls_app_role.sql`](db/migrations/002_rls_app_role.sql) | Non-superuser `NOBYPASSRLS` role `app_user` + `set_tenant_context(UUID)` |
| [`003_invitations_and_audit_logs.sql`](db/migrations/003_invitations_and_audit_logs.sql) | 4-role enum, RLS-enabled `invitations`, append-only `audit_logs` (`UPDATE`/`DELETE` revoked) |
| [`004_last_owner_guard.sql`](db/migrations/004_last_owner_guard.sql) | Deferred constraint trigger blocking loss of an org's last `owner` |
| [`005_invitation_rls_functions.sql`](db/migrations/005_invitation_rls_functions.sql) | `SECURITY DEFINER` public preview + atomic cross-tenant invite acceptance |
| [`006_api_keys_and_usage_records.sql`](db/migrations/006_api_keys_and_usage_records.sql) | RLS-enabled `api_keys` (SHA-256 `key_hash`, scopes) & `usage_records` |
| [`007_api_key_read_lookup.sql`](db/migrations/007_api_key_read_lookup.sql) | Separates `authenticate_api_key_by_hash` from Redis-debounced `touch_api_key_last_used` |
| [`008_tenant_plan_tier.sql`](db/migrations/008_tenant_plan_tier.sql) | Adds `plan` (`free`, `pro`, `enterprise`) for rate-limit tiers |
| [`009_plans_and_billing.sql`](db/migrations/009_plans_and_billing.sql) | Global `plans`, idempotent `webhook_events`, Stripe columns on `tenants` |
| [`010_past_due_grace.sql`](db/migrations/010_past_due_grace.sql) | `past_due_since` for 7-day payment grace before Free fallback |
| [`011_plan_pricing.sql`](db/migrations/011_plan_pricing.sql) | `price_cents` & `currency` catalog fields for `GET /billing/plans` |

### Core Backend Endpoints (`src/http/app.ts`)

- **Auth & Workspaces**: `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /tenants`, `POST /tenants`, `POST /tenants/switch`
- **Projects (RLS-Scoped)**: `GET /projects`, `POST /projects`, `GET /projects/:id`, `PATCH /projects/:id`, `DELETE /projects/:id`
- **RBAC, Invitations & Audit Logs**: `GET /members`, `PATCH /members/:id/role`, `DELETE /members/:id`, `POST /tenants/transfer-ownership`, `GET|POST /invitations`, `DELETE /invitations/:id`, `POST /invitations/:id/resend`, `GET /invitations/preview`, `POST /invitations/accept`, `GET /audit-logs`, `GET /audit-logs/export`
- **API Keys, Metering & Billing**: `GET|POST /api-keys`, `DELETE /api-keys/:id`, `GET /usage`, `GET /billing/plans`, `GET /billing/status`, `GET /entitlements`, `POST /billing/checkout`, `POST /billing/portal`, `POST /webhooks/stripe`

### Frontend UI (`web/`)

- **Auth & Workspace Context**: [`login`](web/src/app/login/page.tsx), [`signup`](web/src/app/signup/page.tsx), [`invite`](web/src/app/invite/page.tsx), and [`WorkspaceSwitcher`](web/src/components/WorkspaceSwitcher.tsx) (`queryClient.clear()` on org switch/logout).
- **Settings & Dashboards**: Projects (`/`), [`Team Settings`](web/src/app/settings/team/page.tsx), [`API Keys`](web/src/app/settings/api-keys/page.tsx), [`Usage & Limits`](web/src/app/usage/page.tsx), [`Billing & Plans`](web/src/app/settings/billing/page.tsx) (with [`UpgradePrompt`](web/src/components/UpgradePrompt.tsx) contextual lock badges/modals), and [`Audit Logs`](web/src/app/audit-logs/page.tsx).

---

## Verification & CI Commands

```bash
# Lint, unit/integration suite, and cross-tenant security penetration suite
npm run lint
npm test
npm run load:bench

# External load runners (requires k6 / locust + running server)
k6 run load-tests/k6_load_test.js
locust -f load-tests/locustfile.py --host http://localhost:3001

# Live PostgreSQL verification scripts as app_user
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_rls_isolation.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase2_schema.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase3_schema.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase4_schema.sql
psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_security_pentest.sql
```

GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) provisions `postgres:17-alpine` + `redis:7-alpine`, applies all migrations, runs every SQL verification script, runs `npm run lint`, TypeScript `tsc --noEmit` (backend & `web/`), `npm run build` in `web/`, `npm test` (with `TEST_DATABASE_URL` connected as `app_user`), `npm run seed`, and `npm run load:bench` on every push and PR.

---

## Vercel Frontend Deployment (`web/`)

1. Import `jitesh2907/Multi-TenantB2BSaaS-Platform` into Vercel and set **Root Directory** to `web` (using [`web/vercel.json`](web/vercel.json)).
2. Add `API_INTERNAL_URL` in Vercel Environment Variables (see [`web/.env.example`](web/.env.example)) pointing to your hosted Backend API URL (`https://...`) so `/api/*` proxies same-origin for `HttpOnly; SameSite=Lax` refresh cookies.
3. On your hosted Backend API, set `CORS_ORIGIN` and `APP_BASE_URL` to `https://multi-tenant-b2-b-saa-s-platform.vercel.app` and set `COOKIE_SECURE=true`.
