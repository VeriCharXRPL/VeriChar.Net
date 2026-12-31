-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Charity needs carry the VeriPro trade category and the delivery postal code.
-- Needs created before this migration remain general contracting, as they were listed.
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS trade_category TEXT;
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS postal_code TEXT;
-- The coarse area shown to the public stays the same while a claim is active.
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_area JSONB;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_trade_category_chk') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_trade_category_chk
      CHECK (trade_category IS NULL OR trade_category IN (
        'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting',
        'medical_supplies', 'logistics_freight', 'emergency_equipment',
        'civil_infrastructure', 'specialized_services'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_postal_code_chk') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_postal_code_chk
      CHECK (postal_code IS NULL OR char_length(postal_code) BETWEEN 1 AND 12);
  END IF;
END
$$;
