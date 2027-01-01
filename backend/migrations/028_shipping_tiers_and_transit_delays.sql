-- Migration 028: logistics-based shipping tiers and the vendor delayed_in_transit flag.
-- December 2026 (Testnet). Idempotent: migrate.js re-runs every file on boot.
--
-- 025 stays reserved for the shelved ML-DSA-65 work.
--
--   1. charity_needs.shipping_tier / shipping_cutoff_seconds: the tier a charity chose for a
--      need and the cutoff seconds resolved from it when the need was written. NULL on needs
--      created before this migration; the app reads NULL as domestic_express (72h).
--   2. donor_gift_requests and charity_need_escrows carry the same pair, snapshotted when the
--      donor starts the gift and when the escrow is linked, so later edits to the need or to a
--      tier default never change the rules of an in-flight escrow. NULL reads as
--      domestic_express (72h).
--   3. delivery_shipping_tracking delay columns: the vendor can flag an attached (shipped),
--      not yet delivered shipment as delayed_in_transit with a short reason and an optional
--      tracking update / carrier note. This never changes the carrier status and cannot pause
--      the escrow's CancelAfter.
--   4. charity_need_events gains 'escrow_rollover_prepared' (logged by the PR #95 rollover
--      route) and 'shipment_delayed_in_transit'. Without this, those audit inserts fail the
--      action CHECK on Postgres.
-- Holds no funds, keys, preimages, or personal data.

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'shipping_tier' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS shipping_tier TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'shipping_cutoff_seconds' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS shipping_cutoff_seconds INTEGER;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'shipping_tier' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS shipping_tier TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'shipping_cutoff_seconds' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS shipping_cutoff_seconds INTEGER;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'shipping_tier' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS shipping_tier TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'shipping_cutoff_seconds' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS shipping_cutoff_seconds INTEGER;
  END IF;
END
$guard$;

DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['charity_needs', 'donor_gift_requests', 'charity_need_escrows'] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint WHERE conrelid = t::regclass AND conname = t || '_shipping_tier_check'
    ) THEN
      EXECUTE format(
        'ALTER TABLE %I ADD CONSTRAINT %I CHECK (shipping_tier IS NULL OR shipping_tier IN
           (''same_day_local'', ''domestic_express'', ''freight_pallet'', ''crew_dispatch'', ''international_customs''))',
        t, t || '_shipping_tier_check');
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint WHERE conrelid = t::regclass AND conname = t || '_shipping_cutoff_check'
    ) THEN
      EXECUTE format(
        'ALTER TABLE %I ADD CONSTRAINT %I CHECK (shipping_cutoff_seconds IS NULL OR shipping_cutoff_seconds BETWEEN 0 AND 31536000)',
        t, t || '_shipping_cutoff_check');
    END IF;
  END LOOP;
END
$$;

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delayed_in_transit' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delayed_in_transit BOOLEAN NOT NULL DEFAULT false;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delay_reason' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delay_reason TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delay_tracking_update' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delay_tracking_update TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delay_carrier_note' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delay_carrier_note TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delayed_at' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delayed_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'delay_updated_at' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS delay_updated_at TIMESTAMPTZ;
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'delivery_shipping_tracking'::regclass AND conname = 'delivery_shipping_tracking_delay_check'
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_delay_check CHECK (
      (delayed_in_transit = false AND delayed_at IS NULL)
      OR (delayed_in_transit = true AND delayed_at IS NOT NULL
          AND delay_reason IS NOT NULL AND char_length(delay_reason) BETWEEN 1 AND 280)
    );
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'delivery_shipping_tracking'::regclass AND conname = 'delivery_shipping_tracking_delay_notes_check'
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_delay_notes_check CHECK (
      (delay_tracking_update IS NULL OR char_length(delay_tracking_update) BETWEEN 1 AND 200)
      AND (delay_carrier_note IS NULL OR char_length(delay_carrier_note) BETWEEN 1 AND 500)
    );
  END IF;
END
$$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
      AND pg_get_constraintdef(oid) LIKE '%shipment_delayed_in_transit%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded', 'gift_requested',
        'release_key_registered', 'charity_half_relocked',
        'escrow_rollover_prepared', 'shipment_delayed_in_transit'));
  END IF;
END
$$;
