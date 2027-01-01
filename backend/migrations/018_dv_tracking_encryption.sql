-- December 2026 (Testnet). Idempotent: migrate.js re-runs every file on boot (this file is safe to
-- run any number of times, on a fresh database after 001-016 or on an existing one with rows).
--
-- Wave 4 DV shelter privacy: carrier tracking numbers are encrypted at rest.
-- A UPS / USPS / FedEx tracking number opens the carrier's PUBLIC tracking page, which can reveal the
-- delivery city / ZIP of a domestic-violence shelter. From this migration on, Postgres stores ZERO
-- plaintext tracking numbers in delivery_shipping_tracking:
--   tracking_ciphertext / tracking_nonce / tracking_auth_tag
--       AES-256-GCM under a key derived from APPLICATION_DATA_KEY (HKDF-SHA-256, info
--       "verichar shipping tracking encryption v1"), 12-byte random nonce, 16-byte tag, AAD bound to
--       the gift (escrow_id) and carrier, so a ciphertext moved onto another row fails to open.
--   tracking_blind_index
--       HMAC-SHA-256 (separate HKDF key, info "verichar shipping tracking blind index v1") over
--       "tracking:<carrier>:<normalized number>", 64 lower-case hex. Deterministic, so the unique
--       index below keeps ONE parcel per gift across every vendor (API: 409 tracking_number_in_use)
--       and carrier webhooks find their shipment by recomputing it. It cannot be reversed without
--       the server key.
--   tracking_last4
--       last four characters only, for the masked charity / funder display ("••••6784").
-- The keys never reach the database; see backend/src/shippingTracking.js and vendorStore.js.
--
-- Existing databases: rows written before 018 keep their plaintext tracking_number until the app
-- seals them (vendorStore.encryptLegacyTrackingNumbers(), run automatically by the Postgres store
-- before its first tracking read or write, or by hand per docs/VERICHAR_DB_MIGRATION_RUNBOOK.md).
-- SQL alone cannot encrypt them because the key lives only in the app. Until then:
--   * delivery_shipping_tracking_tracking_one_form (VALID immediately) - every row holds EITHER the
--     legacy plaintext OR the complete encrypted form, never both, never neither;
--   * delivery_shipping_tracking_no_plaintext - added NOT VALID, so it already refuses every NEW
--     plaintext write, and it is VALIDATED automatically by the first re-run of this file after the
--     last legacy row is sealed (fresh databases validate on the first run);
--   * the 016 unique index on (lower(carrier), upper(tracking_number)) is left in place: it still
--     guards legacy rows and indexes only NULLs once they are sealed. (015 / 016 re-run on every
--     boot and would recreate the plaintext indexes anyway, so they are not dropped here.)

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'tracking_ciphertext' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS tracking_ciphertext BYTEA;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'tracking_nonce' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS tracking_nonce BYTEA;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'tracking_auth_tag' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS tracking_auth_tag BYTEA;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'tracking_blind_index' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS tracking_blind_index TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'delivery_shipping_tracking'::regclass AND attname = 'tracking_last4' AND NOT attisdropped) THEN
    ALTER TABLE delivery_shipping_tracking ADD COLUMN IF NOT EXISTS tracking_last4 TEXT;
  END IF;
END
$guard$;

-- The plaintext column stays (legacy rows, rollback safety) but may now be NULL. Idempotent.
ALTER TABLE delivery_shipping_tracking ALTER COLUMN tracking_number DROP NOT NULL;

DO $$
BEGIN
  -- Shape of the encrypted form (all-or-nothing, exact sizes, hex index, 4-character last4).
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'delivery_shipping_tracking_encrypted_shape' AND conrelid = 'delivery_shipping_tracking'::regclass
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_encrypted_shape CHECK (
      (tracking_blind_index IS NULL AND tracking_ciphertext IS NULL AND tracking_nonce IS NULL
        AND tracking_auth_tag IS NULL AND tracking_last4 IS NULL)
      OR (tracking_blind_index IS NOT NULL AND tracking_blind_index ~ '^[0-9a-f]{64}$'
        AND tracking_ciphertext IS NOT NULL AND octet_length(tracking_ciphertext) BETWEEN 12 AND 34
        AND tracking_nonce IS NOT NULL AND octet_length(tracking_nonce) = 12
        AND tracking_auth_tag IS NOT NULL AND octet_length(tracking_auth_tag) = 16
        AND tracking_last4 IS NOT NULL AND tracking_last4 ~ '^[0-9A-Z]{4}$')
    );
  END IF;

  -- Exactly one form per row: legacy plaintext XOR encrypted. Holds for legacy rows already.
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'delivery_shipping_tracking_tracking_one_form' AND conrelid = 'delivery_shipping_tracking'::regclass
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_tracking_one_form
      CHECK ((tracking_number IS NULL) = (tracking_blind_index IS NOT NULL));
  END IF;

  -- Zero plaintext at rest: refuses every new plaintext write now (NOT VALID), validated below.
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'delivery_shipping_tracking_no_plaintext' AND conrelid = 'delivery_shipping_tracking'::regclass
  ) THEN
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_no_plaintext
      CHECK (tracking_number IS NULL) NOT VALID;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'delivery_shipping_tracking_no_plaintext' AND conrelid = 'delivery_shipping_tracking'::regclass
      AND NOT convalidated
  ) AND NOT EXISTS (SELECT 1 FROM delivery_shipping_tracking WHERE tracking_number IS NOT NULL) THEN
    ALTER TABLE delivery_shipping_tracking VALIDATE CONSTRAINT delivery_shipping_tracking_no_plaintext;
  END IF;
END
$$;

-- One parcel per gift, with zero plaintext: unique on the normalized carrier + keyed blind index.
-- NULLs (legacy rows not sealed yet) are distinct and stay covered by the 016 index.
CREATE UNIQUE INDEX IF NOT EXISTS delivery_shipping_tracking_carrier_blind_uidx
  ON delivery_shipping_tracking (lower(carrier), tracking_blind_index);
