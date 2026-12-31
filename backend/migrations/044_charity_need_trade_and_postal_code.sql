-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Charity needs carry the VeriPro trade category and the delivery postal code.
-- Needs created before this migration remain general contracting, as they were listed.
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS trade_category TEXT;
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS postal_code TEXT;
-- The coarse area shown to the public stays the same while a claim is active.
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_area JSONB;
-- Preserve the previously saved area of claims made before snapshots existed.
UPDATE charity_needs AS n
   SET claimed_area = jsonb_build_object(
         'kind', a.public_bio -> 'coarseArea' -> 'kind',
         'name', a.public_bio -> 'coarseArea' -> 'name',
         'state', a.public_bio -> 'coarseArea' -> 'state')
  FROM applications AS a
 WHERE a.id = n.application_id
   AND n.claimed_area IS NULL
   AND (n.vendor_address IS NOT NULL OR n.claimed_by_member_id IS NOT NULL)
   AND a.public_bio -> 'areaOnly' = 'true'::jsonb
   AND a.public_bio -> 'coarseArea' ->> 'kind' = 'state'
   AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'name') = 'string'
   AND a.public_bio -> 'coarseArea' ->> 'name' <> ''
   AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'state') = 'string'
   AND a.public_bio -> 'coarseArea' ->> 'state' <> '';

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
