-- ============================================================================
-- Migration: 004_last_owner_guard.sql
-- Description: Enforces at the PostgreSQL layer that an existing organization
--              can never lose its last 'owner' via UPDATE or DELETE on
--              `memberships`. Uses a DEFERRABLE INITIALLY DEFERRED constraint
--              trigger so:
--                1. Atomic ownership transfers (promote new owner + demote old
--                   owner in one transaction) succeed at COMMIT.
--                2. Deleting an entire tenant (ON DELETE CASCADE) still works
--                   because the parent `tenants` row no longer exists.
--                3. Any attempt to demote or remove the sole owner fails.
-- ============================================================================

CREATE OR REPLACE FUNCTION enforce_org_has_owner()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Only check when an 'owner' row was deleted or demoted away from 'owner'
    IF (TG_OP = 'DELETE' AND OLD.role = 'owner')
       OR (TG_OP = 'UPDATE' AND OLD.role = 'owner' AND NEW.role <> 'owner') THEN

        -- Allow cascade cleanup when the organization itself is being deleted
        IF EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id)
           AND NOT EXISTS (
               SELECT 1
               FROM memberships
               WHERE tenant_id = OLD.tenant_id
                 AND role = 'owner'
           ) THEN
            RAISE EXCEPTION 'Organization % must retain at least one owner. Transfer ownership first.',
                OLD.tenant_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS trg_enforce_org_has_owner ON memberships;

CREATE CONSTRAINT TRIGGER trg_enforce_org_has_owner
    AFTER UPDATE OR DELETE ON memberships
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION enforce_org_has_owner();
