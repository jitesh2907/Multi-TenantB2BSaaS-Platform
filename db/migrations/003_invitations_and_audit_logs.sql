-- ============================================================================
-- Migration: 003_invitations_and_audit_logs.sql
-- Description: Phase 2 tenant-scoped schema additions:
--              1. Widen memberships.role to ('owner', 'admin', 'member', 'viewer')
--              2. `invitations` (RLS enabled, partial unique pending index)
--              3. `audit_logs` (RLS enabled, append-only immutability for app_user)
-- ============================================================================

-- Allow accepted invitations to grant admin/member/viewer roles on memberships
ALTER TABLE memberships DROP CONSTRAINT IF EXISTS memberships_role_check;
ALTER TABLE memberships
    ADD CONSTRAINT memberships_role_check
    CHECK (role IN ('owner', 'admin', 'member', 'viewer'));

-- ----------------------------------------------------------------------------
-- Enums for invitations
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'invitation_role') THEN
        -- Never allow direct invites as 'owner'
        CREATE TYPE invitation_role AS ENUM ('admin', 'member', 'viewer');
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'invitation_status') THEN
        CREATE TYPE invitation_status AS ENUM ('pending', 'accepted', 'revoked', 'expired');
    END IF;
END
$$;

-- ----------------------------------------------------------------------------
-- 1. invitations (Tenant-Scoped — RLS Enabled)
-- ----------------------------------------------------------------------------
CREATE TABLE invitations (
    id         UUID              PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID              NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email      TEXT              NOT NULL CHECK (email = LOWER(TRIM(email)) AND length(email) > 0),
    role       invitation_role   NOT NULL,
    token_hash TEXT              NOT NULL UNIQUE CHECK (length(token_hash) >= 32),
    invited_by UUID              NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    status     invitation_status NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMPTZ       NOT NULL DEFAULT (NOW() + INTERVAL '48 hours'),
    created_at TIMESTAMPTZ       NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_invitations_tenant_id ON invitations (tenant_id);
CREATE INDEX idx_invitations_expires_at
    ON invitations (expires_at)
    WHERE status = 'pending';

-- Prevent duplicate active ('pending') invites for the same email within an org,
-- while permitting re-invites once an earlier invite is accepted/revoked/expired.
CREATE UNIQUE INDEX uq_invitations_tenant_email_pending
    ON invitations (tenant_id, email)
    WHERE status = 'pending';

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;

CREATE POLICY invitations_tenant_select ON invitations
    FOR SELECT
    USING (tenant_id = app_current_tenant_id());

CREATE POLICY invitations_tenant_insert ON invitations
    FOR INSERT
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY invitations_tenant_update ON invitations
    FOR UPDATE
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY invitations_tenant_delete ON invitations
    FOR DELETE
    USING (tenant_id = app_current_tenant_id());

-- ----------------------------------------------------------------------------
-- 2. audit_logs (Tenant-Scoped, Append-Only — RLS Enabled)
-- ----------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_id    UUID        REFERENCES users(id) ON DELETE SET NULL,
    action      TEXT        NOT NULL CHECK (action ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$'),
    target_type TEXT        NOT NULL CHECK (length(trim(target_type)) > 0),
    target_id   TEXT        NOT NULL CHECK (length(trim(target_id)) > 0),
    metadata    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    ip_address  INET,
    user_agent  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_tenant_id ON audit_logs (tenant_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_logs_tenant_created_at ON audit_logs (tenant_id, created_at DESC);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

-- Append-only policies: SELECT and INSERT only (no UPDATE/DELETE policies)
CREATE POLICY audit_logs_tenant_select ON audit_logs
    FOR SELECT
    USING (tenant_id = app_current_tenant_id());

CREATE POLICY audit_logs_tenant_insert ON audit_logs
    FOR INSERT
    WITH CHECK (tenant_id = app_current_tenant_id());

-- ----------------------------------------------------------------------------
-- Privilege Enforcement (Immutability Rule on audit_logs)
-- Even though 002_rls_app_role.sql set default SELECT/INSERT/UPDATE/DELETE
-- privileges for app_user on new tables, revoke UPDATE/DELETE/TRUNCATE here so
-- even a compromised backend endpoint cannot tamper with audit history.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE invitations TO app_user;
        REVOKE ALL ON TABLE audit_logs FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM app_user;
        GRANT SELECT, INSERT ON TABLE audit_logs TO app_user;
    END IF;
END
$$;
