-- ============================================================================
-- Verification Script: verify_phase4_schema.sql
-- Purpose: Verifies global `plans`, idempotent `webhook_events`, and `tenants`
--          billing/subscription constraints under `app_user`.
-- Usage:   psql "$ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 -f db/tests/verify_phase4_schema.sql
-- ============================================================================

BEGIN;

SET LOCAL ROLE app_user;

DO $$
DECLARE
    v_plan_count      INT;
    v_free_export     BOOLEAN;
    v_pro_export      BOOLEAN;
    v_tenant_id       UUID;
    v_tenant2_id      UUID;
    v_default_plan_id TEXT;
    v_sub_status      TEXT;
    v_cancel_end      BOOLEAN;
BEGIN
    -- 1. Verify seeded plans and capability flags
    SELECT COUNT(*) INTO v_plan_count FROM plans WHERE id IN ('free', 'pro', 'enterprise');
    IF v_plan_count <> 3 THEN
        RAISE EXCEPTION 'FAIL: Expected 3 seeded plans, found %', v_plan_count;
    END IF;

    SELECT (features_json->>'audit_log_export')::boolean INTO v_free_export FROM plans WHERE id = 'free';
    SELECT (features_json->>'audit_log_export')::boolean INTO v_pro_export  FROM plans WHERE id = 'pro';
    IF v_free_export IS DISTINCT FROM FALSE OR v_pro_export IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'FAIL: Unexpected plan feature flags (free=%, pro=%)', v_free_export, v_pro_export;
    END IF;

    -- app_user cannot mutate global plans catalog
    BEGIN
        DELETE FROM plans WHERE id = 'free';
        RAISE EXCEPTION 'FAIL: app_user was able to delete from plans';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;

    -- 2. Verify tenants billing defaults & FK/UNIQUE/CHECK constraints
    INSERT INTO tenants (name, slug)
    VALUES ('Billing Test Org', 'billing-test-org')
    RETURNING id, plan_id, subscription_status, cancel_at_period_end
    INTO v_tenant_id, v_default_plan_id, v_sub_status, v_cancel_end;

    IF v_default_plan_id <> 'free' OR v_sub_status <> 'active' OR v_cancel_end <> FALSE THEN
        RAISE EXCEPTION 'FAIL: Unexpected tenant defaults (plan_id=%, status=%, cancel=%)',
            v_default_plan_id, v_sub_status, v_cancel_end;
    END IF;

    -- Invalid plan_id FK must fail
    BEGIN
        INSERT INTO tenants (name, slug, plan_id)
        VALUES ('Bad Plan Org', 'bad-plan-org', 'nonexistent_tier');
        RAISE EXCEPTION 'FAIL: Invalid plan_id FK was allowed';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    -- Invalid subscription_status CHECK must fail
    BEGIN
        UPDATE tenants SET subscription_status = 'unknown_state' WHERE id = v_tenant_id;
        RAISE EXCEPTION 'FAIL: Invalid subscription_status was allowed';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    -- Duplicate stripe_customer_id must fail unique constraint
    UPDATE tenants SET stripe_customer_id = 'cus_test_123' WHERE id = v_tenant_id;
    INSERT INTO tenants (name, slug) VALUES ('Second Org', 'second-org') RETURNING id INTO v_tenant2_id;
    BEGIN
        UPDATE tenants SET stripe_customer_id = 'cus_test_123' WHERE id = v_tenant2_id;
        RAISE EXCEPTION 'FAIL: Duplicate stripe_customer_id was allowed';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;

    -- 3. Verify webhook_events idempotency PK
    INSERT INTO webhook_events (event_id, event_type, status, payload)
    VALUES ('evt_test_001', 'checkout.session.completed', 'processed', '{"customer":"cus_test_123"}'::jsonb);

    BEGIN
        INSERT INTO webhook_events (event_id, event_type, status)
        VALUES ('evt_test_001', 'checkout.session.completed', 'processed');
        RAISE EXCEPTION 'FAIL: Duplicate webhook event_id was allowed';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;

    RAISE NOTICE 'PASS: Phase 4 plans, webhook_events idempotency, and tenants billing constraints verified.';
END
$$;

ROLLBACK;
