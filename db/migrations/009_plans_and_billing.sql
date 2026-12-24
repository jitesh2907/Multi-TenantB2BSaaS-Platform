-- ============================================================================
-- Migration: 009_plans_and_billing.sql
-- Description: Phase 4 global billing catalog (`plans`), Stripe webhook
--              idempotency log (`webhook_events`), and `tenants` subscription
--              columns (all global tables — no RLS).
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. plans (Global — No RLS)
-- ----------------------------------------------------------------------------
CREATE TABLE plans (
    id               TEXT        PRIMARY KEY CHECK (length(trim(id)) > 0),
    name             TEXT        NOT NULL CHECK (length(trim(name)) > 0),
    stripe_price_id  TEXT        UNIQUE,
    billing_interval TEXT        NOT NULL DEFAULT 'monthly'
                                 CHECK (billing_interval IN ('monthly', 'annual')),
    limits_json      JSONB       NOT NULL
                                 CHECK (limits_json ?& ARRAY[
                                     'max_members',
                                     'max_projects',
                                     'max_api_keys',
                                     'rate_limit_per_min',
                                     'monthly_api_quota'
                                 ]),
    features_json    JSONB       NOT NULL
                                 CHECK (features_json ?& ARRAY[
                                     'audit_log_export',
                                     'custom_webhooks',
                                     'priority_support'
                                 ]),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed canonical internal plan tiers
INSERT INTO plans (id, name, stripe_price_id, billing_interval, limits_json, features_json)
VALUES
    (
        'free',
        'Free',
        NULL,
        'monthly',
        '{"max_members": 3, "max_projects": 3, "max_api_keys": 2, "rate_limit_per_min": 60, "monthly_api_quota": 10000}'::jsonb,
        '{"audit_log_export": false, "custom_webhooks": false, "priority_support": false}'::jsonb
    ),
    (
        'pro',
        'Pro',
        'price_pro_monthly',
        'monthly',
        '{"max_members": 25, "max_projects": 50, "max_api_keys": 20, "rate_limit_per_min": 1000, "monthly_api_quota": 250000}'::jsonb,
        '{"audit_log_export": true, "custom_webhooks": true, "priority_support": false}'::jsonb
    ),
    (
        'enterprise',
        'Enterprise',
        'price_enterprise_monthly',
        'monthly',
        '{"max_members": 500, "max_projects": 1000, "max_api_keys": 100, "rate_limit_per_min": 10000, "monthly_api_quota": 5000000}'::jsonb,
        '{"audit_log_export": true, "custom_webhooks": true, "priority_support": true}'::jsonb
    )
ON CONFLICT (id) DO NOTHING;

-- ----------------------------------------------------------------------------
-- 2. webhook_events (Global — No RLS, Idempotency Log)
-- ----------------------------------------------------------------------------
CREATE TABLE webhook_events (
    event_id     TEXT        PRIMARY KEY CHECK (length(trim(event_id)) > 0),
    event_type   TEXT        NOT NULL CHECK (length(trim(event_type)) > 0),
    status       TEXT        NOT NULL CHECK (status IN ('processed', 'failed', 'ignored')),
    payload      JSONB,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_webhook_events_processed_at ON webhook_events (processed_at DESC);

-- ----------------------------------------------------------------------------
-- 3. Extend tenants table with billing & subscription state
-- ----------------------------------------------------------------------------
ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS plan_id TEXT NOT NULL DEFAULT 'free' REFERENCES plans(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS stripe_subscription_id TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS subscription_status TEXT NOT NULL DEFAULT 'active'
        CHECK (subscription_status IN ('active', 'trialing', 'past_due', 'canceled', 'unpaid')),
    ADD COLUMN IF NOT EXISTS current_period_end TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE;

-- Sync any existing rows that only had `plan` set from migration 008
UPDATE tenants
SET plan_id = plan
WHERE plan IS NOT NULL
  AND plan_id <> plan;

-- ----------------------------------------------------------------------------
-- Grants for app_user
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE plans FROM app_user;
        GRANT SELECT ON TABLE plans TO app_user;

        REVOKE DELETE, TRUNCATE ON TABLE webhook_events FROM app_user;
        GRANT SELECT, INSERT, UPDATE ON TABLE webhook_events TO app_user;
    END IF;
END
$$;
