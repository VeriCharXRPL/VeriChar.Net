-- Migration 032: freight / LTL and retail fulfillment carriers, and self-serve partner
-- onboarding tracks (local vendor, freight / carrier, national retail).
-- December 2026 (Testnet). Idempotent: migrate.js re-runs every file on boot, and this file is
-- safe to run any number of times on a fresh database or on one that already has rows.
--
-- 025 stays reserved for the shelved ML-DSA-65 work.
--
--   1. delivery_shipping_tracking.carrier and charity_delivery_notifications.carrier accept the
--      new carrier codes next to ups / usps / fedex:
--        fedex_freight, ups_freight, dhl, amazon_logistics, ltl_freight
--      Naming a carrier code is a tracking format, not a partnership: no carrier or retailer is
--      presented as having signed on with VeriChar.
--   2. Tracking numbers may now be as short as 6 characters (an LTL PRO / Bill of Lading), so the
--      legacy plaintext format check and the 018 encrypted-shape check (ciphertext length equals
--      the normalized number length) allow 6-34 characters instead of 12-34. Tracking numbers stay
--      encrypted at rest exactly as migration 018 set up (AES-256-GCM, AAD bound to the gift and
--      carrier, keyed blind index, last four characters only).
--   3. Optional, non-PII freight details on a shipment: bill_of_lading_last4 (last four characters
--      only; the full Bill of Lading number is never stored), liftgate_required, pallet_count.
--      No addresses, names, signatures, or contacts.
--   4. vendor_profiles partner onboarding: partner_type (default 'local_vendor', so every existing
--      vendor is unchanged), coverage_scope (default 'local'; 'nationwide' for national retailers
--      and freight carriers), default_shipping_tier (validated against the migration 028 tiers),
--      business_name (used for the OFAC / SAM.gov name screen), usdot_number, mc_number,
--      fulfillment_mode, supported_carriers.
-- A carrier "delivered" scan still only queues the charity's delivery notice. It never releases
-- funds. VeriChar holds no funds and charges no fee.

-- 1. Carrier codes.
-- Select the target constraints before reading their definitions: other schemas may be dropped concurrently.
DO $$
DECLARE
  t TEXT;
  allowed TEXT := $c$carrier IN ('ups', 'usps', 'fedex', 'fedex_freight', 'ups_freight', 'dhl', 'amazon_logistics', 'ltl_freight')$c$;
BEGIN
  FOREACH t IN ARRAY ARRAY['delivery_shipping_tracking', 'charity_delivery_notifications'] LOOP
    IF NOT EXISTS (
      WITH current_constraint AS MATERIALIZED (
        SELECT oid FROM pg_constraint
        WHERE conrelid = t::regclass AND conname = t || '_carrier_check'
      )
      SELECT 1 FROM current_constraint WHERE pg_get_constraintdef(oid) LIKE '%ltl_freight%'
    ) THEN
      EXECUTE format('ALTER TABLE %I DROP CONSTRAINT IF EXISTS %I', t, t || '_carrier_check');
      EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s)', t, t || '_carrier_check', allowed);
    END IF;
  END LOOP;
END
$$;

-- 2. Shorter freight tracking numbers (6-34 normalized characters).
DO $$
BEGIN
  IF NOT EXISTS (
    WITH current_constraint AS MATERIALIZED (
      SELECT oid FROM pg_constraint
      WHERE conrelid = 'delivery_shipping_tracking'::regclass
        AND conname = 'delivery_shipping_tracking_tracking_number_check'
    )
    SELECT 1 FROM current_constraint WHERE pg_get_constraintdef(oid) LIKE '%{6,34}%'
  ) THEN
    ALTER TABLE delivery_shipping_tracking DROP CONSTRAINT IF EXISTS delivery_shipping_tracking_tracking_number_check;
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_tracking_number_check
      CHECK (tracking_number IS NULL OR tracking_number ~ '^[0-9A-Z]{6,34}$');
  END IF;

  IF NOT EXISTS (
    WITH current_constraint AS MATERIALIZED (
      SELECT oid FROM pg_constraint
      WHERE conrelid = 'delivery_shipping_tracking'::regclass
        AND conname = 'delivery_shipping_tracking_encrypted_shape'
    )
    SELECT 1 FROM current_constraint WHERE pg_get_constraintdef(oid) LIKE '%octet_length(tracking_ciphertext) >= 6%'
  ) THEN
    ALTER TABLE delivery_shipping_tracking DROP CONSTRAINT IF EXISTS delivery_shipping_tracking_encrypted_shape;
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_encrypted_shape CHECK (
      (tracking_blind_index IS NULL AND tracking_ciphertext IS NULL AND tracking_nonce IS NULL
        AND tracking_auth_tag IS NULL AND tracking_last4 IS NULL)
      OR (tracking_blind_index IS NOT NULL AND tracking_blind_index ~ '^[0-9a-f]{64}$'
        AND tracking_ciphertext IS NOT NULL AND octet_length(tracking_ciphertext) BETWEEN 6 AND 34
        AND tracking_nonce IS NOT NULL AND octet_length(tracking_nonce) = 12
        AND tracking_auth_tag IS NOT NULL AND octet_length(tracking_auth_tag) = 16
        AND tracking_last4 IS NOT NULL AND tracking_last4 ~ '^[0-9A-Z]{4}$')
    );
  END IF;
END
$$;

-- 3. Optional freight details (non-PII).
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'bill_of_lading_last4' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS bill_of_lading_last4 TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'liftgate_required' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS liftgate_required BOOLEAN;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'pallet_count' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS pallet_count INTEGER;
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'delivery_shipping_tracking'::regclass AND conname = 'delivery_shipping_tracking_freight_details_check'
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_freight_details_check CHECK (
      (bill_of_lading_last4 IS NULL OR bill_of_lading_last4 ~ '^[0-9A-Z]{4}$')
      AND (pallet_count IS NULL OR pallet_count BETWEEN 1 AND 99)
    );
  END IF;
END
$$;

-- 4. Partner onboarding tracks on vendor profiles.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'partner_type' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS partner_type TEXT NOT NULL DEFAULT 'local_vendor';
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'coverage_scope' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS coverage_scope TEXT NOT NULL DEFAULT 'local';
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'default_shipping_tier' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS default_shipping_tier TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'business_name' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS business_name TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'usdot_number' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS usdot_number TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'mc_number' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS mc_number TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'fulfillment_mode' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS fulfillment_mode TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'vendor_profiles'::regclass AND attname = 'supported_carriers' AND NOT attisdropped) THEN
    ALTER TABLE vendor_profiles ADD COLUMN IF NOT EXISTS supported_carriers JSONB NOT NULL DEFAULT '[]'::jsonb;
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_partner_type_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_partner_type_check
      CHECK (partner_type IN ('local_vendor', 'freight_carrier', 'national_retail'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_coverage_scope_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_coverage_scope_check
      CHECK (coverage_scope IN ('local', 'regional', 'nationwide'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_default_shipping_tier_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_default_shipping_tier_check
      CHECK (default_shipping_tier IS NULL OR default_shipping_tier IN
        ('same_day_local', 'domestic_express', 'freight_pallet', 'crew_dispatch', 'international_customs'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_business_name_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_business_name_check
      CHECK (business_name IS NULL OR char_length(business_name) BETWEEN 1 AND 120);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_usdot_number_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_usdot_number_check
      CHECK (usdot_number IS NULL OR (usdot_number ~ '^[0-9]{1,8}$' AND partner_type = 'freight_carrier'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_mc_number_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_mc_number_check
      CHECK (mc_number IS NULL OR (mc_number ~ '^[0-9]{5,7}$' AND partner_type = 'freight_carrier'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_fulfillment_mode_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_fulfillment_mode_check
      CHECK (fulfillment_mode IS NULL OR fulfillment_mode IN ('direct_ship', 'freight_ltl', 'retail_order_link', 'edi_webhook'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'vendor_profiles'::regclass AND conname = 'vendor_profiles_supported_carriers_check') THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_supported_carriers_check
      CHECK (jsonb_typeof(supported_carriers) = 'array' AND jsonb_array_length(supported_carriers) <= 8);
  END IF;
END
$$;
