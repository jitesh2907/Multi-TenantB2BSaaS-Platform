-- ============================================================================
-- Migration: 001_initial_schema.sql
-- Description: Core multi-tenant B2B SaaS schema (users, tenants, memberships,
--              projects) with PostgreSQL Row-Level Security (RLS) on projects.
-- ============================================================================

-- Required for gen_random_uuid() on PostgreSQL < 13 (built-in on PG 13+)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- Helper: Fail-closed tenant context lookup for RLS policies
-- Returns NULL when app.current_tenant_id is unset or empty, ensuring
-- tenant_id = app_current_tenant_id() evaluates to UNKNOWN (deny by default).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_current_tenant_id()
RETURNS UUID
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$;

-- ----------------------------------------------------------------------------
-- 1. users (Global — No RLS)
-- ----------------------------------------------------------------------------
CREATE TABLE users (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT        NOT NULL UNIQUE,
    password_hash TEXT        NOT NULL,
    full_name     TEXT        NOT NULL CHECK (length(trim(full_name)) > 0),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce case-insensitive email uniqueness alongside the exact UNIQUE constraint
CREATE UNIQUE INDEX idx_users_email_lower ON users (LOWER(email));

-- ----------------------------------------------------------------------------
-- 2. tenants (Organizations — Global Root, No RLS)
-- ----------------------------------------------------------------------------
CREATE TABLE tenants (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT        NOT NULL CHECK (length(trim(name)) > 0),
    slug       TEXT        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------------------------------------------------------
-- 3. memberships (Links Users to Orgs — No RLS in bootstrap phase)
-- ----------------------------------------------------------------------------
CREATE TABLE memberships (
    id        UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id   UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role      TEXT        NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_memberships_user_tenant UNIQUE (user_id, tenant_id)
);

CREATE INDEX idx_memberships_user_id ON memberships (user_id);
CREATE INDEX idx_memberships_tenant_id ON memberships (tenant_id);

-- ----------------------------------------------------------------------------
-- 4. projects (First Tenant-Scoped Table — RLS Enabled)
-- ----------------------------------------------------------------------------
CREATE TABLE projects (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL CHECK (length(trim(name)) > 0),
    description TEXT,
    created_by  UUID        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_projects_tenant_id ON projects (tenant_id);
CREATE INDEX idx_projects_created_by ON projects (created_by);

-- Enable and force RLS so even the table owner is subject to policies.
-- NOTE: In production, the application connection MUST use a non-superuser
-- role without BYPASSRLS, because superusers/BYPASSRLS roles ignore RLS.
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;

CREATE POLICY projects_tenant_select ON projects
    FOR SELECT
    USING (tenant_id = app_current_tenant_id());

CREATE POLICY projects_tenant_insert ON projects
    FOR INSERT
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY projects_tenant_update ON projects
    FOR UPDATE
    USING (tenant_id = app_current_tenant_id())
    WITH CHECK (tenant_id = app_current_tenant_id());

CREATE POLICY projects_tenant_delete ON projects
    FOR DELETE
    USING (tenant_id = app_current_tenant_id());
