-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Charity needs carry the VeriPro trade category and the delivery postal code.
-- Needs created before this migration remain general contracting, as they were listed.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'trade_category' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS trade_category TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'postal_code' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS postal_code TEXT;
  END IF;
END
$guard$;
-- The coarse area shown to the public stays the same while a claim is active.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'claimed_area' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_area JSONB;
  END IF;
END
$guard$;
-- Only active claims still missing a snapshot are candidates for the backfill.
CREATE INDEX IF NOT EXISTS charity_needs_claimed_area_backfill_idx
  ON charity_needs (application_id)
  WHERE claimed_area IS NULL AND status = 'open'
    AND withdrawn_at IS NULL AND vendor_address IS NOT NULL;

-- Preserve the previously saved area of claims made before snapshots existed.
DO $$
DECLARE trigger_state "char";
BEGIN
  IF EXISTS (
    SELECT 1 FROM charity_needs AS n
       JOIN applications AS a ON a.id = n.application_id
      WHERE n.claimed_area IS NULL
        AND n.status = 'open'
        AND n.withdrawn_at IS NULL
        AND n.vendor_address IS NOT NULL
        AND (n.listing_expires_at > NOW() OR EXISTS (
          SELECT 1 FROM charity_need_escrows AS funded
           WHERE funded.need_id = n.id AND funded.status = 'funded'))
        AND a.public_bio -> 'areaOnly' = 'true'::jsonb
        AND a.public_bio -> 'coarseArea' ->> 'kind' = 'state'
        AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'name') = 'string'
        AND a.public_bio -> 'coarseArea' ->> 'name' <> ''
        AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'state') = 'string'
        AND a.public_bio -> 'coarseArea' ->> 'state' <> ''
        AND NOT EXISTS (
          SELECT 1 FROM charity_need_escrows AS e
           WHERE e.need_id = n.id AND e.status IN ('released', 'refunded'))
  ) THEN
    -- This backfill changes only claimed_area. Keep legacy care text exactly as stored,
    -- and restore the care trigger, which also protects care payees and amounts.
    SELECT tgenabled INTO trigger_state FROM pg_trigger
     WHERE tgrelid = 'charity_needs'::regclass AND tgname = 'charity_needs_care_template';
    IF trigger_state = 'O' THEN
      ALTER TABLE charity_needs DISABLE TRIGGER charity_needs_care_template;
    END IF;

    UPDATE charity_needs AS target
       SET claimed_area = candidates.area
      FROM (
        SELECT n.id, jsonb_build_object(
                 'kind', a.public_bio -> 'coarseArea' -> 'kind',
                 'name', a.public_bio -> 'coarseArea' -> 'name',
                 'state', a.public_bio -> 'coarseArea' -> 'state') AS area
        FROM charity_needs AS n
       JOIN applications AS a ON a.id = n.application_id
      WHERE n.claimed_area IS NULL
        AND n.status = 'open'
        AND n.withdrawn_at IS NULL
        AND n.vendor_address IS NOT NULL
        AND (n.listing_expires_at > NOW() OR EXISTS (
          SELECT 1 FROM charity_need_escrows AS funded
           WHERE funded.need_id = n.id AND funded.status = 'funded'))
        AND a.public_bio -> 'areaOnly' = 'true'::jsonb
        AND a.public_bio -> 'coarseArea' ->> 'kind' = 'state'
        AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'name') = 'string'
        AND a.public_bio -> 'coarseArea' ->> 'name' <> ''
        AND jsonb_typeof(a.public_bio -> 'coarseArea' -> 'state') = 'string'
        AND a.public_bio -> 'coarseArea' ->> 'state' <> ''
        AND NOT EXISTS (
          SELECT 1 FROM charity_need_escrows AS e
           WHERE e.need_id = n.id AND e.status IN ('released', 'refunded'))
      ) AS candidates
     WHERE target.id = candidates.id
       AND target.claimed_area IS NULL;

    IF trigger_state = 'O' THEN
      ALTER TABLE charity_needs ENABLE TRIGGER charity_needs_care_template;
    END IF;
  END IF;
END
$$;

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
