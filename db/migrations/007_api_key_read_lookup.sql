-- ============================================================================
-- Migration: 007_api_key_read_lookup.sql
-- Description: Separates read-only API key authentication (joining active
--              creator membership role for RBAC) from `last_used_at` updates
--              so the backend can debounce writes via Redis (at most once/min).
-- ============================================================================

DROP FUNCTION IF EXISTS authenticate_api_key_by_hash(TEXT);

CREATE OR REPLACE FUNCTION authenticate_api_key_by_hash(p_key_hash TEXT)
RETURNS TABLE (
    id           UUID,
    tenant_id    UUID,
    created_by   UUID,
    scopes       TEXT[],
    creator_role TEXT,
    expires_at   TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT k.id,
           k.tenant_id,
           k.created_by,
           k.scopes,
           m.role AS creator_role,
           k.expires_at
    FROM api_keys k
    JOIN memberships m
      ON m.tenant_id = k.tenant_id
     AND m.user_id = k.created_by
    WHERE k.key_hash = p_key_hash
      AND k.revoked_at IS NULL
      AND (k.expires_at IS NULL OR k.expires_at > NOW())
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION touch_api_key_last_used(p_key_id UUID)
RETURNS VOID
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    UPDATE api_keys
    SET last_used_at = NOW()
    WHERE id = p_key_id
      AND revoked_at IS NULL;
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        GRANT EXECUTE ON FUNCTION authenticate_api_key_by_hash(TEXT) TO app_user;
        GRANT EXECUTE ON FUNCTION touch_api_key_last_used(UUID) TO app_user;
    END IF;
END
$$;
