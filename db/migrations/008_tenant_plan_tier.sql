-- ============================================================================
-- Migration: 008_tenant_plan_tier.sql
-- Description: Adds billing plan tier (`free`, `pro`, `enterprise`) to `tenants`
--              so per-tenant rate limiting can enforce tiered quotas.
-- ============================================================================

ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS plan TEXT NOT NULL DEFAULT 'free'
    CHECK (plan IN ('free', 'pro', 'enterprise'));
