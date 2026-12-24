-- ============================================================================
-- Migration: 005_invitation_rls_functions.sql
-- Description: SECURITY DEFINER helpers allowing unauthenticated invite
--              preview by 256-bit token hash and atomic cross-tenant invite
--              acceptance, while keeping `invitations` RLS-protected for all
--              normal tenant-scoped queries.
-- ============================================================================

CREATE OR REPLACE FUNCTION lookup_pending_invitation_by_token_hash(p_token_hash TEXT)
RETURNS TABLE (
    id          UUID,
    tenant_id   UUID,
    tenant_name TEXT,
    email       TEXT,
    role        invitation_role,
    expires_at  TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT i.id,
           i.tenant_id,
           t.name AS tenant_name,
           i.email,
           i.role,
           i.expires_at
    FROM invitations i
    JOIN tenants t ON t.id = i.tenant_id
    WHERE i.token_hash = p_token_hash
      AND i.status = 'pending'
      AND i.expires_at > NOW()
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION accept_invitation_by_token_hash(
    p_token_hash TEXT,
    p_user_id    UUID,
    p_user_email TEXT
)
RETURNS TABLE (
    tenant_id   UUID,
    tenant_name TEXT,
    tenant_slug TEXT,
    role        TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_inv RECORD;
    v_tenant RECORD;
BEGIN
    SELECT i.id, i.tenant_id, i.email, i.role, i.status, i.expires_at
    INTO v_inv
    FROM invitations i
    WHERE i.token_hash = p_token_hash
    FOR UPDATE;

    IF NOT FOUND OR v_inv.status <> 'pending' OR v_inv.expires_at <= NOW() THEN
        RAISE EXCEPTION 'Invitation is invalid or has expired.' USING ERRCODE = 'no_data_found';
    END IF;

    IF LOWER(TRIM(p_user_email)) <> v_inv.email THEN
        RAISE EXCEPTION 'Signed-in email does not match the invitation email.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    INSERT INTO memberships (user_id, tenant_id, role)
    VALUES (p_user_id, v_inv.tenant_id, v_inv.role::text);

    UPDATE invitations
    SET status = 'accepted'
    WHERE id = v_inv.id;

    SELECT t.id, t.name, t.slug
    INTO v_tenant
    FROM tenants t
    WHERE t.id = v_inv.tenant_id;

    RETURN QUERY SELECT v_tenant.id, v_tenant.name, v_tenant.slug, v_inv.role::text;
END
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        GRANT EXECUTE ON FUNCTION lookup_pending_invitation_by_token_hash(TEXT) TO app_user;
        GRANT EXECUTE ON FUNCTION accept_invitation_by_token_hash(TEXT, UUID, TEXT) TO app_user;
    END IF;
END
$$;
