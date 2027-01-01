-- Donor-side release conditions, own-oracle model (Q1): the need's vendor key and charity
-- key hold the two encrypted 2-of-2 shares. Idempotent: every statement can run again on
-- each boot.
--
-- The party creating the escrow, the donor's own device, makes the PREIMAGE-SHA-256
-- condition and fulfillment when they give (assets/verichar-release-kit.js, built from
-- backend/src/releaseKit.js). The fulfillment is sealed (AES-256-GCM) and the sealing key
-- split 2-of-2 on that device: share 1 encrypted to the need's registered vendor key,
-- share 2 to the need's registered charity key (oracle-rules R10). VeriChar stores only
-- public data: the condition, the sealed envelope, the two encrypted shares, the charity's
-- half re-locked to the vendor key after it confirms delivery (R35), and the parties'
-- signed key statements. Never a preimage, fulfillment, sealing key, or readable share.
--
-- There is no release condition pool and no replacement batch. The stage 5 pool is
-- permanently removed below.

-- 1. Permanently remove the stage 5 release condition pool.
DO $$
DECLARE c TEXT;
BEGIN
  IF to_regclass('release_conditions') IS NOT NULL THEN
    FOR c IN SELECT conname FROM pg_constraint
              WHERE conrelid = 'donor_gift_requests'::regclass AND contype = 'f'
                AND confrelid = 'release_conditions'::regclass
    LOOP
      EXECUTE format('ALTER TABLE donor_gift_requests DROP CONSTRAINT %I', c);
    END LOOP;
  END IF;
END $$;
DROP TABLE IF EXISTS release_conditions CASCADE;
DROP FUNCTION IF EXISTS release_conditions_assign_once() CASCADE;
DROP FUNCTION IF EXISTS release_conditions_pool_retired() CASCADE;

-- 2. VeriChar's own oracle: each need has two release keys, one vendor key and one charity key,
--    neither held by VeriChar. Each is
--    a P-256 PUBLIC key bound to the need, the role and the key fingerprint by the party's
--    XRPL account (the need's vendor address, or the charity's linked wallet):
--      attestation 'wallet_signature'        : a statement signed with that account's key
--                                              (signer_public_key + signature);
--      attestation 'charity_wallet_session'  : charity only: registered from the charity
--                                              portal under the charity's wallet sign-in
--                                              (no raw key handling by the charity).
--    key_protection 'device_webauthn' is the charity's device-bound key (non-extractable,
--    unlocked with passcode / fingerprint / Face ID); 'software' is a key file (vendor, or
--    the command-line fallback). Written once per need and role; never changed or deleted,
--    because gifts already locked to a key can only be released with it.
CREATE TABLE IF NOT EXISTS need_release_keys (
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  role TEXT NOT NULL CHECK (role IN ('vendor', 'charity')),
  key_id TEXT NOT NULL CHECK (key_id ~ '^[0-9a-f]{64}$'),
  public_key_jwk JSONB NOT NULL CHECK (jsonb_typeof(public_key_jwk) = 'object' AND NOT (public_key_jwk ? 'd')),
  signer_address TEXT NOT NULL CHECK (signer_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  signer_public_key TEXT CHECK (signer_public_key ~ '^(02|03|ED)[0-9A-F]{64}$'),
  signature TEXT CHECK (signature ~ '^([0-9A-F]{2}){8,72}$'),
  attestation TEXT NOT NULL DEFAULT 'wallet_signature' CHECK (attestation IN ('wallet_signature', 'charity_wallet_session')),
  key_protection TEXT NOT NULL DEFAULT 'software' CHECK (key_protection IN ('software', 'device_webauthn')),
  registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (need_id, role),
  CONSTRAINT need_release_keys_attestation_shape CHECK (
    (attestation = 'wallet_signature' AND signer_public_key IS NOT NULL AND signature IS NOT NULL)
    OR (attestation = 'charity_wallet_session' AND role = 'charity' AND signer_public_key IS NULL AND signature IS NULL))
);
-- Databases that ran an earlier draft of this migration (Testnet branch only) get the same shape.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'need_release_keys'::regclass AND attname = 'attestation' AND NOT attisdropped) THEN
    ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS attestation TEXT NOT NULL DEFAULT 'wallet_signature'
      CHECK (attestation IN ('wallet_signature', 'charity_wallet_session'));
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'need_release_keys'::regclass AND attname = 'key_protection' AND NOT attisdropped) THEN
    ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS key_protection TEXT NOT NULL DEFAULT 'software'
      CHECK (key_protection IN ('software', 'device_webauthn'));
  END IF;
END
$guard$;
ALTER TABLE need_release_keys ALTER COLUMN signer_public_key DROP NOT NULL;
ALTER TABLE need_release_keys ALTER COLUMN signature DROP NOT NULL;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'need_release_keys'::regclass
                 AND conname = 'need_release_keys_attestation_shape') THEN
    ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_attestation_shape CHECK (
      (attestation = 'wallet_signature' AND signer_public_key IS NOT NULL AND signature IS NOT NULL)
      OR (attestation = 'charity_wallet_session' AND role = 'charity' AND signer_public_key IS NULL AND signature IS NULL));
  END IF;
END $$;
-- The vendor and charity of one need never share a key (two parties, two keys).
CREATE UNIQUE INDEX IF NOT EXISTS need_release_keys_distinct_idx ON need_release_keys (need_id, key_id);
CREATE OR REPLACE FUNCTION need_release_keys_write_once() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'a registered release key cannot be changed or removed' USING ERRCODE = 'check_violation';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS need_release_keys_write_once ON need_release_keys;
CREATE TRIGGER need_release_keys_write_once BEFORE UPDATE OR DELETE ON need_release_keys
  FOR EACH ROW EXECUTE FUNCTION need_release_keys_write_once();

-- 3. Where each request's condition came from, and the donor-made release kit (public parts).
--    Requests made before this migration (stage 5, Testnet only) are labeled legacy_stage5:
--    they carry no kit; their refund (CancelAfter) is unchanged. Every new request is
--    donor_device and must carry a kit.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'condition_source' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS condition_source TEXT;
  END IF;
END
$guard$;
UPDATE donor_gift_requests SET condition_source = 'legacy_stage5' WHERE condition_source IS NULL;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'condition_source' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE donor_gift_requests ALTER COLUMN condition_source SET NOT NULL;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'sealed_envelope' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS sealed_envelope JSONB;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'oracle_shares' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS oracle_shares JSONB;
  END IF;
END
$guard$;
-- The charity's half, re-locked to the vendor key on the charity's device after it confirmed
-- delivery (R35), and its statement (signed by the charity wallet, or posted under the
-- charity's wallet sign-in from the portal). Ciphertext only: it opens only with the vendor key.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'charity_half' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS charity_half JSONB;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'charity_half_statement' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS charity_half_statement JSONB;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'charity_half_at' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS charity_half_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_condition_source_check') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_condition_source_check
      CHECK (condition_source IN ('donor_device', 'legacy_stage5'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_release_kit_check') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_release_kit_check
      CHECK ((condition_source = 'donor_device') = (sealed_envelope IS NOT NULL AND oracle_shares IS NOT NULL));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_condition_format') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_condition_format
      CHECK (condition ~ '^A0258020[0-9A-F]{64}810120$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_release_kit_shape') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_release_kit_shape
      CHECK (sealed_envelope IS NULL OR (jsonb_typeof(sealed_envelope) = 'object'
             AND sealed_envelope->>'condition' = condition
             AND jsonb_typeof(oracle_shares) = 'array' AND jsonb_array_length(oracle_shares) = 2
             AND oracle_shares->0->>'role' = 'vendor' AND oracle_shares->1->>'role' = 'charity'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_charity_half_shape') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_charity_half_shape
      CHECK ((charity_half IS NULL) = (charity_half_statement IS NULL AND charity_half_at IS NULL)
             AND (charity_half IS NULL OR (condition_source = 'donor_device' AND status = 'linked'
               AND charity_half->>'condition' = condition AND charity_half->>'role' = 'charity'
               AND charity_half->>'recipient' = 'vendor')));
  END IF;
END $$;

-- 4. A condition is used once, ever: donor_gift_requests.condition is UNIQUE, and a new
--    request's condition must not be one an escrow already linked carries (once a
--    fulfillment is revealed by an EscrowFinish, any other escrow with the same condition
--    could be finished by anyone). New requests are always donor_device.
CREATE OR REPLACE FUNCTION donor_gift_requests_condition_once() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.condition IS NOT DISTINCT FROM OLD.condition
     AND NEW.condition_source IS NOT DISTINCT FROM OLD.condition_source THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'a gift request''s condition cannot be changed' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.condition_source IS DISTINCT FROM 'donor_device' THEN
    RAISE EXCEPTION 'release conditions are made only on the donor''s device' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM charity_need_escrows WHERE condition = NEW.condition) THEN
    RAISE EXCEPTION 'condition already used' USING ERRCODE = 'unique_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS donor_gift_requests_condition_once ON donor_gift_requests;
CREATE TRIGGER donor_gift_requests_condition_once BEFORE INSERT OR UPDATE ON donor_gift_requests
  FOR EACH ROW EXECUTE FUNCTION donor_gift_requests_condition_once();

-- The release kit is written once with the request and never changed; the charity half is
-- written once (NULL -> value) and never changed.
CREATE OR REPLACE FUNCTION donor_gift_requests_kit_frozen() RETURNS trigger AS $$
BEGIN
  IF NEW.sealed_envelope IS DISTINCT FROM OLD.sealed_envelope OR NEW.oracle_shares IS DISTINCT FROM OLD.oracle_shares THEN
    RAISE EXCEPTION 'release kit cannot be changed' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.charity_half IS NOT NULL AND (NEW.charity_half IS DISTINCT FROM OLD.charity_half
     OR NEW.charity_half_statement IS DISTINCT FROM OLD.charity_half_statement
     OR NEW.charity_half_at IS DISTINCT FROM OLD.charity_half_at) THEN
    RAISE EXCEPTION 'the charity half cannot be changed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS donor_gift_requests_kit_frozen ON donor_gift_requests;
CREATE TRIGGER donor_gift_requests_kit_frozen BEFORE UPDATE ON donor_gift_requests
  FOR EACH ROW EXECUTE FUNCTION donor_gift_requests_kit_frozen();

-- Audit events for the own-oracle flow (signed by the party's XRPL wallet, so actor_method
-- stays 'wallet'). Same constraint name as 007/008; replaced only when it lacks the new values.
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
       AND pg_get_constraintdef(oid) LIKE '%charity_half_relocked%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded', 'gift_requested',
        'release_key_registered', 'charity_half_relocked'));
  END IF;
END $$;
