-- ============================================================================
-- Verification Script: verify_rls_isolation.sql
-- Purpose: Proves schema constraints, `app_user` least-privilege role flags,
--          `projects` RLS enforcement, transaction-local tenant context reset,
--          and cross-tenant isolation.
-- Usage:   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_rls_isolation.sql
-- Note:    Runs inside a transaction and rolls back at the end so no test
--          records remain in the database.
-- ============================================================================

BEGIN;

-- 0. Verify `app_user` exists and cannot bypass RLS, and `projects` enforces RLS
DO $$
DECLARE
    v_super      BOOLEAN;
    v_bypassrls  BOOLEAN;
    v_canlogin   BOOLEAN;
    v_rls        BOOLEAN;
    v_force_rls  BOOLEAN;
BEGIN
    SELECT rolsuper, rolbypassrls, rolcanlogin
    INTO v_super, v_bypassrls, v_canlogin
    FROM pg_roles
    WHERE rolname = 'app_user';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'FAIL: Role app_user does not exist. Run 002_rls_app_role.sql first.';
    END IF;
    IF v_super OR v_bypassrls OR NOT v_canlogin THEN
        RAISE EXCEPTION 'FAIL: app_user flags invalid (rolsuper=%, rolbypassrls=%, rolcanlogin=%)',
            v_super, v_bypassrls, v_canlogin;
    END IF;

    SELECT relrowsecurity, relforcerowsecurity
    INTO v_rls, v_force_rls
    FROM pg_class
    WHERE oid = 'projects'::regclass;

    IF NOT v_rls OR NOT v_force_rls THEN
        RAISE EXCEPTION 'FAIL: projects RLS not fully enabled (rls=%, force_rls=%)',
            v_rls, v_force_rls;
    END IF;
END
$$;

-- Seed two users, two tenants, and memberships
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

-- Switch to the dedicated restricted application role
SET LOCAL ROLE app_user;

DO $$
DECLARE
    v_alice_id   UUID;
    v_bob_id     UUID;
    v_acme_id      UUID;
    v_globex_id    UUID;
    v_acme_proj_id UUID;
    v_count        INT;
    v_affected     INT;
BEGIN
    SELECT id INTO v_alice_id  FROM users   WHERE email = 'alice@acme.test';
    SELECT id INTO v_bob_id    FROM users   WHERE email = 'bob@globex.test';
    SELECT id INTO v_acme_id   FROM tenants WHERE slug  = 'acme-corp';
    SELECT id INTO v_globex_id FROM tenants WHERE slug  = 'globex-inc';

    -- 1. Verify duplicate membership (user_id, tenant_id) is rejected
    BEGIN
        INSERT INTO memberships (user_id, tenant_id, role)
        VALUES (v_alice_id, v_acme_id, 'member');
        RAISE EXCEPTION 'FAIL: Duplicate membership was unexpectedly allowed';
    EXCEPTION WHEN unique_violation THEN
        NULL; -- Expected
    END;

    -- 2. Verify non-URL-safe tenant slug is rejected
    BEGIN
        INSERT INTO tenants (name, slug)
        VALUES ('Bad Org', 'Bad Slug!');
        RAISE EXCEPTION 'FAIL: Non-URL-safe slug was unexpectedly allowed';
    EXCEPTION WHEN check_violation THEN
        NULL; -- Expected
    END;

    -- 3. Verify fail-closed behavior when app.current_tenant_id is unset
    PERFORM set_config('app.current_tenant_id', '', true);
    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Expected 0 projects when tenant context is unset, got %', v_count;
    END IF;

    BEGIN
        INSERT INTO projects (tenant_id, name, description, created_by)
        VALUES (v_acme_id, 'Unscoped Project', 'Should fail', v_alice_id);
        RAISE EXCEPTION 'FAIL: INSERT succeeded without app.current_tenant_id';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected RLS violation (42501)
    END;

    -- 4. Set transaction-local context to Acme Corp via set_tenant_context()
    PERFORM set_tenant_context(v_acme_id);

    INSERT INTO projects (tenant_id, name, description, created_by)
    VALUES (v_acme_id, 'Acme Apollo', 'First Acme project', v_alice_id)
    RETURNING id INTO v_acme_proj_id;

    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'FAIL: Expected 1 Acme project, got %', v_count;
    END IF;

    -- 5. Attempt cross-tenant INSERT and tenant-hopping UPDATE while scoped to Acme Corp
    BEGIN
        INSERT INTO projects (tenant_id, name, description, created_by)
        VALUES (v_globex_id, 'Spoofed Globex Project', 'Should fail', v_alice_id);
        RAISE EXCEPTION 'FAIL: Cross-tenant INSERT succeeded under Acme context';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected RLS violation (42501)
    END;

    BEGIN
        UPDATE projects SET tenant_id = v_globex_id WHERE name = 'Acme Apollo';
        RAISE EXCEPTION 'FAIL: Cross-tenant UPDATE (tenant_id reassignment) succeeded';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected RLS WITH CHECK violation (42501)
    END;

    -- 6. Switch context to Globex Inc: Acme project must be invisible and immutable
    PERFORM set_tenant_context(v_globex_id);

    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex saw % project(s) belonging to Acme', v_count;
    END IF;

    UPDATE projects SET name = 'Hijacked' WHERE name = 'Acme Apollo';
    GET DIAGNOSTICS v_affected = ROW_COUNT;
    IF v_affected <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex updated % Acme project(s)', v_affected;
    END IF;

    DELETE FROM projects WHERE name = 'Acme Apollo';
    GET DIAGNOSTICS v_affected = ROW_COUNT;
    IF v_affected <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex deleted % Acme project(s)', v_affected;
    END IF;

    -- Direct lookup/delete by Acme's exact project UUID without WHERE tenant_id
    SELECT COUNT(*) INTO v_count FROM projects WHERE id = v_acme_proj_id;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex selected Acme project by exact id %', v_acme_proj_id;
    END IF;

    DELETE FROM projects WHERE id = v_acme_proj_id;
    GET DIAGNOSTICS v_affected = ROW_COUNT;
    IF v_affected <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex deleted Acme project by exact id %', v_acme_proj_id;
    END IF;

    -- 7. Create a Globex project and verify strict 1-project isolation per tenant
    INSERT INTO projects (tenant_id, name, description, created_by)
    VALUES (v_globex_id, 'Globex Atlas', 'First Globex project', v_bob_id);

    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'FAIL: Expected 1 Globex project, got %', v_count;
    END IF;

    PERFORM set_tenant_context(v_acme_id);
    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 1 THEN
        RAISE EXCEPTION 'FAIL: Expected 1 Acme project after Globex insert, got %', v_count;
    END IF;

    RAISE NOTICE 'PASS: All multi-tenant schema constraints, app_user flags, and RLS isolation checks passed.';
END
$$;

-- 8. Verify SET LOCAL / set_tenant_context() reverts when transaction scope ends
-- (Using COMMIT + cleanup would persist outside ROLLBACK; SAVEPOINT proves
-- transaction-local GUC reset while keeping the outer test transaction clean.)
SELECT set_config('app.current_tenant_id', '', true);

SAVEPOINT sp_reset_check;
SELECT set_tenant_context(id) FROM tenants WHERE slug = 'acme-corp';
ROLLBACK TO SAVEPOINT sp_reset_check;

DO $$
DECLARE
    v_ctx   UUID;
    v_count INT;
BEGIN
    v_ctx := app_current_tenant_id();
    IF v_ctx IS NOT NULL THEN
        RAISE EXCEPTION 'FAIL: Expected app_current_tenant_id() to reset to NULL, got %', v_ctx;
    END IF;

    SELECT COUNT(*) INTO v_count FROM projects;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Expected 0 projects after context reset, got %', v_count;
    END IF;
END
$$;

ROLLBACK;
