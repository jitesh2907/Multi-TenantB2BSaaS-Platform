-- ============================================================================
-- Migration: 002_rls_app_role.sql
-- Description: Creates a dedicated, non-superuser, NOBYPASSRLS application role
--              (`app_user`) and a typed transaction-local tenant context helper.
--
-- IMPORTANT:
--   Never connect the application backend as `postgres` or any SUPERUSER /
--   BYPASSRLS role, because those roles automatically bypass PostgreSQL RLS.
--   Rotate `app_user`'s password via `ALTER ROLE app_user WITH PASSWORD '...'`
--   (or provision via your secrets manager) outside local development.
-- ============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user
            LOGIN
            PASSWORD 'change_me_in_production'
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    ELSE
        -- Ensure an existing role cannot retain elevated privileges
        ALTER ROLE app_user
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

-- Least-privilege grants for application runtime queries
REVOKE CREATE ON SCHEMA public FROM app_user;
GRANT USAGE ON SCHEMA public TO app_user;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE users, tenants, memberships, projects
    TO app_user;

-- Ensure future tenant-scoped tables/functions added by migrations are usable by app_user
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;

-- Transaction-local helper: sets `app.current_tenant_id` for the current
-- transaction only (`is_local = true`, equivalent to `SET LOCAL`), safe for
-- parameterized calls like `SELECT set_tenant_context($1);`
CREATE OR REPLACE FUNCTION set_tenant_context(p_tenant_id UUID)
RETURNS UUID
LANGUAGE sql
AS $$
    SELECT set_config('app.current_tenant_id', p_tenant_id::text, true)::uuid;
$$;

GRANT EXECUTE ON FUNCTION app_current_tenant_id() TO app_user;
GRANT EXECUTE ON FUNCTION set_tenant_context(UUID) TO app_user;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO app_user;
