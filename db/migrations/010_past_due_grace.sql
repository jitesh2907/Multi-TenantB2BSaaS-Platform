-- ============================================================================
-- Migration: 010_past_due_grace.sql
-- Description: Tracks `past_due_since` on `tenants` so EntitlementsService can
--              enforce a bounded grace period before downgrading past_due orgs.
-- ============================================================================

ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS past_due_since TIMESTAMPTZ;
