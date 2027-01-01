-- Charity Portal stage 5: one destination tag per need, and the donor side (Testnet).
-- Idempotent: every statement can run again on each boot.
-- Stores public ledger facts and public PREIMAGE-SHA-256 conditions only. No names,
-- contact details, keys, preimages, or fulfillments.

-- 1. Each need gets its own unique, stable DestinationTag (UInt32, 1..4294967295). Donor
--    escrows must carry it; matching a gift to a need requires it.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS destination_tag BIGINT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag_source' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS destination_tag_source TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag_assigned_at' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS destination_tag_assigned_at TIMESTAMPTZ;
  END IF;
END
$guard$;

-- Backfill needs created before tags existed, oldest first. A need that already named a
-- vendor destination tag keeps it when no other need holds it (gifts made earlier carry
-- that tag); every other need gets a random unused tag. vendor_destination_tag is kept
-- as the record of what earlier gifts may carry (the legacy fallback reads it).
DO $$
DECLARE
  r RECORD;
  candidate BIGINT;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('charity_needs:destination_tag'));
  FOR r IN
    SELECT id, vendor_destination_tag FROM charity_needs
    WHERE destination_tag IS NULL ORDER BY created_at, id
  LOOP
    candidate := r.vendor_destination_tag;
    IF candidate IS NOT NULL AND candidate >= 1
       AND NOT EXISTS (SELECT 1 FROM charity_needs WHERE destination_tag = candidate) THEN
      UPDATE charity_needs
         SET destination_tag = candidate, destination_tag_source = 'legacy_vendor_tag',
             destination_tag_assigned_at = now()
       WHERE id = r.id;
    ELSE
      LOOP
        candidate := 1 + floor(random() * 4294967295)::BIGINT;
        EXIT WHEN NOT EXISTS (SELECT 1 FROM charity_needs WHERE destination_tag = candidate);
      END LOOP;
      UPDATE charity_needs
         SET destination_tag = candidate, destination_tag_source = 'backfilled',
             destination_tag_assigned_at = now()
       WHERE id = r.id;
    END IF;
  END LOOP;
END $$;

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN destination_tag SET NOT NULL;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag_source' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN destination_tag_source SET NOT NULL;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'destination_tag_assigned_at' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN destination_tag_assigned_at SET NOT NULL;
  END IF;
END
$guard$;
CREATE UNIQUE INDEX IF NOT EXISTS charity_needs_destination_tag_idx ON charity_needs (destination_tag);

-- pg_constraint lookups are scoped to this table (conrelid): see 007.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass
                 AND conname = 'charity_needs_destination_tag_range') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_destination_tag_range
      CHECK (destination_tag BETWEEN 1 AND 4294967295);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass
                 AND conname = 'charity_needs_destination_tag_source_check') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_destination_tag_source_check
      CHECK (destination_tag_source IN ('assigned', 'backfilled', 'legacy_vendor_tag'));
  END IF;
END $$;

-- How a linked gift was matched: by the need's tag, or by the documented fallback for an
-- escrow created before the need had a tag (flagged everywhere it is shown).
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'match_method' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS match_method TEXT NOT NULL DEFAULT 'destination_tag';
  END IF;
END
$guard$;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_need_escrows'::regclass
                 AND conname = 'charity_need_escrows_match_method_check') THEN
    ALTER TABLE charity_need_escrows ADD CONSTRAINT charity_need_escrows_match_method_check
      CHECK (match_method IN ('destination_tag', 'legacy_pre_tag'));
  END IF;
END $$;

-- 2. (Removed.) Stage 5 briefly had a server-side pool of pre-made release conditions.
--    It is permanently removed: release conditions are made only on the donor's own device
--    (releaseKit.js; migration 009 drops the pool table from databases that had it).

-- 3. Donor gift requests: the terms VeriChar prepared for a donor's own EscrowCreate.
--    VeriChar never signs or submits; the donor's wallet does. A request becomes a linked
--    gift only after the validated ledger shows a matching EscrowCreate.
CREATE TABLE IF NOT EXISTS donor_gift_requests (
  id UUID PRIMARY KEY,
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  condition TEXT NOT NULL UNIQUE CHECK (condition ~ '^A0258020[0-9A-F]{64}810120$'),
  destination TEXT NOT NULL CHECK (destination ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  destination_tag BIGINT NOT NULL CHECK (destination_tag BETWEEN 1 AND 4294967295),
  amount_drops NUMERIC(18, 0) NOT NULL CHECK (amount_drops > 0),
  cancel_after BIGINT NOT NULL CHECK (cancel_after BETWEEN 0 AND 4294967295),
  method TEXT NOT NULL CHECK (method IN ('xaman', 'manual')),
  donor_account TEXT CHECK (donor_account IS NULL OR donor_account ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  payload_uuid TEXT CHECK (payload_uuid IS NULL OR payload_uuid ~ '^[0-9a-f-]{36}$'),
  status TEXT NOT NULL DEFAULT 'started' CHECK (status IN ('started', 'linked')),
  create_tx_hash TEXT CHECK (create_tx_hash IS NULL OR create_tx_hash ~ '^[0-9A-F]{64}$'),
  escrow_id UUID REFERENCES charity_need_escrows(id),
  -- A started request holds the need until expires_at so two donors do not lock gifts for
  -- the same need at once; last_ledger_sequence bounds a manual transaction.
  last_ledger_sequence BIGINT CHECK (last_ledger_sequence IS NULL OR last_ledger_sequence BETWEEN 1 AND 4294967295),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  linked_at TIMESTAMPTZ,
  CHECK (expires_at > created_at),
  CHECK ((status = 'linked') = (escrow_id IS NOT NULL AND create_tx_hash IS NOT NULL AND linked_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS donor_gift_requests_need_idx ON donor_gift_requests (need_id, created_at);
CREATE INDEX IF NOT EXISTS donor_gift_requests_donor_idx ON donor_gift_requests (donor_account) WHERE donor_account IS NOT NULL;
CREATE INDEX IF NOT EXISTS charity_need_escrows_owner_idx ON charity_need_escrows (escrow_owner);

-- Audit events for the donor flow: actor_method 'donor' and action 'gift_requested'.
-- Same constraint names as 007, replaced only when the definition lacks the new values
-- (007's own checks look for 'ledger' and 'delivery_confirmed', which these still contain).
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_actor_method_check'
       AND pg_get_constraintdef(oid) LIKE '%donor%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_actor_method_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_actor_method_check
      CHECK (actor_method IN ('wallet', 'email', 'ledger', 'donor'));
  END IF;
END $$;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
       AND pg_get_constraintdef(oid) LIKE '%gift_requested%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded', 'gift_requested'));
  END IF;
END $$;
