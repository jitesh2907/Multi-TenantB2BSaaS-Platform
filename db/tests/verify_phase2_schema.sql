-- ============================================================================
-- Verification Script: verify_phase2_schema.sql
-- Purpose: Proves Phase 2 schema constraints, RLS isolation on `invitations`
--          and `audit_logs`, partial unique pending-invite enforcement, and
--          append-only immutability on `audit_logs` for `app_user`.
-- Usage:   psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase2_schema.sql
-- ============================================================================

BEGIN;

-- Seed two users and two tenants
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

-- Run assertions as restricted app_user
SET LOCAL ROLE app_user;

DO $$
DECLARE
    v_alice_id   UUID;
    v_acme_id    UUID;
    v_globex_id  UUID;
    v_inv_id     UUID;
    v_audit_id   UUID;
    v_count      INT;
    v_expires    TIMESTAMPTZ;
    v_created    TIMESTAMPTZ;
BEGIN
    SELECT id INTO v_alice_id  FROM users   WHERE email = 'alice@acme.test';
    SELECT id INTO v_acme_id   FROM tenants WHERE slug  = 'acme-corp';
    SELECT id INTO v_globex_id FROM tenants WHERE slug  = 'globex-inc';

    -- ------------------------------------------------------------------------
    -- 1. Invitations: RLS + role enum + lowercase email + partial unique index
    -- ------------------------------------------------------------------------
    PERFORM set_tenant_context(v_acme_id);

    -- Direct invite as 'owner' must fail enum constraint
    BEGIN
        EXECUTE format(
            'INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by) VALUES (%L, %L, %L, %L, %L)',
            v_acme_id, 'newuser@acme.test', 'owner', repeat('a', 64), v_alice_id
        );
        RAISE EXCEPTION 'FAIL: Direct invite as owner was unexpectedly allowed';
    EXCEPTION WHEN invalid_text_representation THEN
        NULL; -- Expected
    END;

    -- Non-lowercase email must fail CHECK constraint
    BEGIN
        INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by)
        VALUES (v_acme_id, 'MixedCase@Acme.test', 'member', repeat('b', 64), v_alice_id);
        RAISE EXCEPTION 'FAIL: Mixed-case email was unexpectedly allowed';
    EXCEPTION WHEN check_violation THEN
        NULL; -- Expected
    END;

    -- Valid pending invitation defaults expires_at ~48h ahead
    INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by)
    VALUES (v_acme_id, 'teammate@acme.test', 'admin', repeat('c', 64), v_alice_id)
    RETURNING id, expires_at, created_at INTO v_inv_id, v_expires, v_created;

    IF v_expires < v_created + INTERVAL '47 hours 59 minutes' THEN
        RAISE EXCEPTION 'FAIL: Expected default expires_at ~48h from created_at';
    END IF;

    -- Duplicate pending invite for same (tenant_id, email) must fail partial unique index
    BEGIN
        INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by)
        VALUES (v_acme_id, 'teammate@acme.test', 'viewer', repeat('d', 64), v_alice_id);
        RAISE EXCEPTION 'FAIL: Duplicate pending invite was unexpectedly allowed';
    EXCEPTION WHEN unique_violation THEN
        NULL; -- Expected
    END;

    -- Revoking first invite allows re-inviting the same email in the same org
    UPDATE invitations SET status = 'revoked' WHERE id = v_inv_id;

    INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by)
    VALUES (v_acme_id, 'teammate@acme.test', 'member', repeat('e', 64), v_alice_id);

    -- Cross-tenant RLS on invitations: Globex sees 0 Acme invites
    PERFORM set_tenant_context(v_globex_id);
    SELECT COUNT(*) INTO v_count FROM invitations;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex saw % Acme invitation(s)', v_count;
    END IF;

    -- ------------------------------------------------------------------------
    -- 2. Audit Logs: RLS + append-only immutability (no UPDATE/DELETE)
    -- ------------------------------------------------------------------------
    PERFORM set_tenant_context(v_acme_id);

    -- Insert user-triggered audit event and system event (actor_id IS NULL)
    INSERT INTO audit_logs (
        tenant_id, actor_id, action, target_type, target_id, metadata, ip_address, user_agent
    )
    VALUES (
        v_acme_id,
        v_alice_id,
        'member.invited',
        'invitation',
        v_inv_id::text,
        '{"after":{"role":"admin","email":"teammate@acme.test"}}'::jsonb,
        '203.0.113.42'::inet,
        'curl/8.0'
    )
    RETURNING id INTO v_audit_id;

    INSERT INTO audit_logs (tenant_id, actor_id, action, target_type, target_id, metadata)
    VALUES (v_acme_id, NULL, 'invitation.expired', 'invitation', v_inv_id::text, '{}'::jsonb);

    SELECT COUNT(*) INTO v_count FROM audit_logs;
    IF v_count <> 2 THEN
        RAISE EXCEPTION 'FAIL: Expected 2 Acme audit logs, got %', v_count;
    END IF;

    -- Immutability check: app_user cannot UPDATE audit_logs
    BEGIN
        UPDATE audit_logs SET action = 'tampered.action' WHERE id = v_audit_id;
        RAISE EXCEPTION 'FAIL: app_user was able to UPDATE audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected (42501)
    END;

    -- Immutability check: app_user cannot DELETE from audit_logs
    BEGIN
        DELETE FROM audit_logs WHERE id = v_audit_id;
        RAISE EXCEPTION 'FAIL: app_user was able to DELETE from audit_logs';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected (42501)
    END;

    -- Cross-tenant RLS on audit_logs: Globex sees 0 Acme logs and cannot insert into Acme
    PERFORM set_tenant_context(v_globex_id);
    SELECT COUNT(*) INTO v_count FROM audit_logs;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'FAIL: Globex saw % Acme audit log(s)', v_count;
    END IF;

    BEGIN
        INSERT INTO audit_logs (tenant_id, actor_id, action, target_type, target_id)
        VALUES (v_acme_id, NULL, 'spoofed.event', 'project', '123');
        RAISE EXCEPTION 'FAIL: Globex inserted an audit log into Acme';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL; -- Expected RLS violation (42501)
    END;

    RAISE NOTICE 'PASS: Phase 2 invitations & append-only audit_logs constraints, RLS, and immutability verified.';
END
$$;

ROLLBACK;
