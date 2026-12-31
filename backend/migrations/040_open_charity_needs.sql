-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Open charity needs on VeriPro: charities publish needs with no named vendor;
-- any verified pro claims a need atomically (first come, first served), setting
-- the payee wallet before any donor EscrowCreate locks funds.
-- Existing needs with a vendor_name and vendor_address stay as they are (treated as claimed).

ALTER TABLE charity_needs ALTER COLUMN vendor_name DROP NOT NULL;
ALTER TABLE charity_needs ALTER COLUMN vendor_address DROP NOT NULL;

ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_by_member_id TEXT;
ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;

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
      AND pg_get_constraintdef(oid) LIKE '%''claimed''%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published', 'claimed',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded', 'gift_requested',
        'release_key_registered', 'charity_half_relocked',
        'escrow_rollover_prepared', 'shipment_delayed_in_transit'));
  END IF;
END
$$;
