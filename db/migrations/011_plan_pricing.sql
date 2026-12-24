-- ============================================================================
-- Migration: 011_plan_pricing.sql
-- Description: Adds unit price (`price_cents`) and `currency` columns to global
--              `plans` catalog for `GET /billing/plans`.
-- ============================================================================

ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS price_cents INTEGER NOT NULL DEFAULT 0 CHECK (price_cents >= 0),
    ADD COLUMN IF NOT EXISTS currency    TEXT    NOT NULL DEFAULT 'usd' CHECK (length(trim(currency)) > 0);

UPDATE plans SET price_cents = 0,     currency = 'usd' WHERE id = 'free';
UPDATE plans SET price_cents = 2900,  currency = 'usd' WHERE id = 'pro';
UPDATE plans SET price_cents = 19900, currency = 'usd' WHERE id = 'enterprise';
