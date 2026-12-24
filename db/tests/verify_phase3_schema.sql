-- ============================================================================
-- Verification Script: verify_phase3_schema.sql
-- Purpose: Proves RLS isolation, SHA-256/scope constraints, and key lookup on
--          `api_keys`, plus RLS isolation and atomic upsert increments on
--          `usage_records`.
-- Usage:   psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase3_schema.sql
-- ============================================================================

BEGIN;

WITH
    u1 AS (
        INSERT INTO users (email, password_hash, full_name)
        VALUES ('alice@acme.test', '$2b$12$placeholder_hash_alice', 'Alice Acme')
        RETURNING id
    ),
    u2 AS (
        INSERT INTO users (email, password_hash, full_name)
        VALUES ('bob@globex.test', '$2b$12$placeholder_hash_bob', 'Bob Globex')
        RETURNING id
    ),
    t1 AS (
        INSERT INTO tenants (name, slug)
        VALUES ('Acme Corp', 'acme-corp')
        RETURNING id
    ),
    t2 AS (
        INSERT INTO tenants (name, slug)
        VALUES ('Globex Inc', 'globex-inc')
        RETURNING id
    )
INSERT INTO memberships (user_id, tenant_id, role)
SELECT u1.id, t1.id, 'owner' FROM u1, t1
UNION ALL
SELECT u2.id, t2.id, 'owner' FROM u2, t2;

SET LOCAL ROLE app_user;

DO $$
DECLARE
    v_alice_id     UUID;
    v_acme_id      UUID;
    v_globex_id    UUID;
    v_key_id       UUID;
    v_auth_tenant  UUID;
    v_count        INT;
    v_usage_total  BIGINT;
    v_bucket       TIMESTAMPTZ := date_trunc('hour', NOW());
    v_hash_active  TEXT := repeat('a', 64);
    v_hash_expired TEXT := repeat('b', 64);
BEGIN
    SELECT id INTO v_alice_id  FROM users   WHERE email = 'alice@acme.test';
    SELECT id INTO v_acme_id   FROM tenants WHERE slug  = 'acme-corp';
    SELECT id INTO v_globex_id FROM tenants WHERE slug  = 'globex-inc';

    -- ------------------------------------------------------------------------
    -- 1. api_keys: constraints, RLS isolation, and authenticate_api_key_by_hash
    -- ------------------------------------------------------------------------
    PERFORM set_tenant_context(v_acme_id);

    -- Invalid key_hash (not 64-char SHA-256 hex) must fail
    BEGIN
        INSERT INTO api_keys (tenant_id, created_by, name, key_prefix, key_hash, scopes)
        VALUES (v_acme_id, v_alice_id, 'Bad Hash', 'org_live_1234', 'plaintext-key', ARRAY['projects:read']);
        RAISE EXCEPTION 'FAIL: Non-SHA-256 key_hash was allowed';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    -- Empty scopes array must fail
    BEGIN
        INSERT INTO api_keys (tenant_id, created_by, name, key_prefix, key_hash, scopes)
        VALUES (v_acme_id, v_alice_id, 'Empty Scopes', 'org_live_1234', repeat('c', 64), ARRAY[]::text[]);
        RAISE EXCEPTION 'FAIL: Empty scopes array was allowed';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    -- Insert active key and expired key
    INSERT INTO api_keys (tenant_id, created_by, name, key_prefix, key_hash, scopes)
    VALUES (v_acme_id, v_alice_id, 'CI Pipeline Key', 'org_live_a1b2', v_hash_active, ARRAY['projects:read', 'projects:write'])
    RETURNING id INTO v_key_id;

    INSERT INTO api_keys (tenant_id, created_by, name, key_prefix, key_hash, scopes, expires_at)
    VALUES (v_acme_id, v_alice_id, 'Expired Key', 'org_live_exp1', v_hash_expired, ARRAY['projects:read'], NOW() - INTERVAL '1 hour');

    -- Clear tenant context (simulating incoming API-key request) and authenticate
    PERFORM set_config('app.current_tenant_id', '', true);

    SELECT tenant_id INTO v_auth_tenant
    FROM authenticate_api_key_by_hash(v_hash_active);
    IF v_auth_tenant <> v_acme_id THEN
        RAISE EXCEPTION 'FAIL: Expected active key to resolve Acme tenant';
    END IF;

    -- Expired key must not authenticate
    SELECT COUNT(*) INTO v_count
    FROM authenticate_api_key_by_hash(v_hash_expired);
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Expired API key unexpectedly authenticated';
    END IF;

    -- Revoke active key and confirm authenticate_api_key_by_hash rejects it
    PERFORM set_tenant_context(v_acme_id);
    UPDATE api_keys SET revoked_at = NOW() WHERE id = v_key_id;

    SELECT COUNT(*) INTO v_count
    FROM authenticate_api_key_by_hash(v_hash_active);
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Revoked API key unexpectedly authenticated';
    END IF;

    -- Globex sees 0 Acme api_keys
    PERFORM set_tenant_context(v_globex_id);
    SELECT COUNT(*) INTO v_count FROM api_keys;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex saw % Acme api_keys', v_count;
    END IF;

    -- ------------------------------------------------------------------------
    -- 2. usage_records: upsert increment constraint + RLS isolation
    -- ------------------------------------------------------------------------
    PERFORM set_tenant_context(v_acme_id);

    INSERT INTO usage_records (tenant_id, metric, count, period_start)
    VALUES (v_acme_id, 'api_requests', 5, v_bucket)
    ON CONFLICT (tenant_id, metric, period_start)
    DO UPDATE SET count = usage_records.count + EXCLUDED.count, updated_at = NOW();

    INSERT INTO usage_records (tenant_id, metric, count, period_start)
    VALUES (v_acme_id, 'api_requests', 3, v_bucket)
    ON CONFLICT (tenant_id, metric, period_start)
    DO UPDATE SET count = usage_records.count + EXCLUDED.count, updated_at = NOW();

    SELECT COUNT(*), SUM(count)
    INTO v_count, v_usage_total
    FROM usage_records
    WHERE metric = 'api_requests' AND period_start = v_bucket;

    IF v_count <> 1 OR v_usage_total <> 8 THEN
        RAISE EXCEPTION 'FAIL: Expected 1 upserted row with count=8, got rows=%, sum=%', v_count, v_usage_total;
    END IF;

    -- Globex sees 0 Acme usage_records and cannot upsert into Acme
    PERFORM set_tenant_context(v_globex_id);
    SELECT COUNT(*) INTO v_count FROM usage_records;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex saw % Acme usage_records', v_count;
    END IF;

    BEGIN
        INSERT INTO usage_records (tenant_id, metric, count, period_start)
        VALUES (v_acme_id, 'api_requests', 1, v_bucket);
        RAISE EXCEPTION 'FAIL: Globex inserted usage_record into Acme';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: Phase 3 api_keys & usage_records constraints, RLS, and upsert verified.';
END
$$;

ROLLBACK;
