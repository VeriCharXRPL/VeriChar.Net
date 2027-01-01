-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Open charity needs on VeriPro: charities publish needs with no named vendor;
-- any verified pro claims a need atomically (first come, first served), setting
-- the payee wallet before any donor EscrowCreate locks funds.
-- Existing needs with a vendor_name and vendor_address stay as they are (treated as claimed).

-- ALTER TABLE takes an ACCESS EXCLUSIVE lock even when nothing changes; avoid it on normal boots.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_attribute
              WHERE attrelid = 'charity_needs'::regclass AND attname = 'vendor_name' AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN vendor_name DROP NOT NULL;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_attribute
              WHERE attrelid = 'charity_needs'::regclass AND attname = 'vendor_address' AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN vendor_address DROP NOT NULL;
  END IF;
END
$$;

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'claimed_by_member_id' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_by_member_id TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'claimed_at' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_vendor_pair_chk'
  ) THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_vendor_pair_chk
      CHECK ((vendor_name IS NULL) = (vendor_address IS NULL));
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS charity_needs_unclaimed_open_idx
  ON charity_needs (status, listing_expires_at)
  WHERE vendor_address IS NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
      AND pg_get_constraintdef(oid) LIKE '%''claim_released''%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published', 'claimed', 'claim_released',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded', 'gift_requested',
        'release_key_registered', 'charity_half_relocked',
        'escrow_rollover_prepared', 'shipment_delayed_in_transit'));
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS charity_needs_claimed_by_member_idx
  ON charity_needs (claimed_by_member_id) WHERE claimed_by_member_id IS NOT NULL;

-- Release keys remain write-once, except that releasing an unfunded VeriPro claim
-- retires that claim's unused vendor key in the same transaction.
CREATE OR REPLACE FUNCTION need_release_keys_write_once() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.role = 'vendor'
       AND current_setting('verichar.release_claim', true) = OLD.need_id::text
       AND NOT EXISTS (SELECT 1 FROM donor_gift_requests g WHERE g.need_id = OLD.need_id)
       AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = OLD.need_id)
       AND EXISTS (SELECT 1 FROM charity_needs n WHERE n.id = OLD.need_id AND n.vendor_address IS NULL) THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'a registered release key cannot be changed or removed' USING ERRCODE = 'check_violation';
END $$ LANGUAGE plpgsql;
