-- ============================================================================
-- Migration: 006_api_keys_and_usage_records.sql
-- Description: Phase 3 tenant-scoped tables (both with PostgreSQL RLS):
--              1. `api_keys` (SHA-256 hashed service/CI keys with prefix & scopes)
--              2. `usage_records` (time-bucketed counters with upsert constraint)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. api_keys (Tenant-Scoped — RLS Enabled)
-- ----------------------------------------------------------------------------
CREATE TABLE api_keys (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    created_by   UUID        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name         TEXT        NOT NULL CHECK (length(trim(name)) > 0),
    key_prefix   TEXT        NOT NULL CHECK (length(key_prefix) BETWEEN 8 AND 24),
    key_hash     TEXT        NOT NULL UNIQUE CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    scopes       TEXT[]      NOT NULL CHECK (cardinality(scopes) > 0),
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_api_keys_tenant_id ON api_keys (tenant_id);
CREATE INDEX idx_api_keys_created_by ON api_keys (created_by);
CREATE INDEX idx_api_keys_key_prefix
    ON api_keys (key_prefix)
    WHERE revoked_at IS NULL;

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY api_keys_tenant_select ON api_keys
    FOR SELECT
    USING (tenant_id = app_current_tenant_id());

CREATE POLICY api_keys_tenant_insert ON api_keys
    FOR INSERT
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY api_keys_tenant_update ON api_keys
    FOR UPDATE
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY api_keys_tenant_delete ON api_keys
    FOR DELETE
    USING (tenant_id = app_current_tenant_id());

-- SECURITY DEFINER helper so incoming API-key requests (which do not know
-- tenant_id beforehand) can resolve and authenticate a 256-bit key hash
-- while keeping `api_keys` strictly RLS-protected for normal queries.
CREATE OR REPLACE FUNCTION authenticate_api_key_by_hash(p_key_hash TEXT)
RETURNS TABLE (
    id         UUID,
    tenant_id  UUID,
    created_by UUID,
    scopes     TEXT[]
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    RETURN QUERY
    UPDATE api_keys k
    SET last_used_at = NOW()
    WHERE k.key_hash = p_key_hash
      AND k.revoked_at IS NULL
      AND (k.expires_at IS NULL OR k.expires_at > NOW())
    RETURNING k.id, k.tenant_id, k.created_by, k.scopes;
END
$$;

-- ----------------------------------------------------------------------------
-- 2. usage_records (Tenant-Scoped — RLS Enabled)
-- ----------------------------------------------------------------------------
CREATE TABLE usage_records (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    metric       TEXT        NOT NULL CHECK (metric ~ '^[a-z0-9_]+$'),
    count        BIGINT      NOT NULL DEFAULT 0 CHECK (count >= 0),
    period_start TIMESTAMPTZ NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_usage_records_tenant_metric_period
        UNIQUE (tenant_id, metric, period_start)
);

CREATE INDEX idx_usage_records_tenant_id ON usage_records (tenant_id);
CREATE INDEX idx_usage_records_tenant_metric_period
    ON usage_records (tenant_id, metric, period_start DESC);

ALTER TABLE usage_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_records FORCE ROW LEVEL SECURITY;

CREATE POLICY usage_records_tenant_select ON usage_records
    FOR SELECT
    USING (tenant_id = app_current_tenant_id());

CREATE POLICY usage_records_tenant_insert ON usage_records
    FOR INSERT
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY usage_records_tenant_update ON usage_records
    FOR UPDATE
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY usage_records_tenant_delete ON usage_records
    FOR DELETE
    USING (tenant_id = app_current_tenant_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE api_keys, usage_records TO app_user;
        GRANT EXECUTE ON FUNCTION authenticate_api_key_by_hash(TEXT) TO app_user;
    END IF;
END
$$;
