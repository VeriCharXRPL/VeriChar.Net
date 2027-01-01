-- Charity Portal stage 4: delivery confirmation (Testnet). Idempotent.
-- Stores ledger facts (addresses, sequence, amounts, hashes), evidence fingerprints, and
-- signed statements only. No files, names, contact details, keys, preimages, or fulfillments.

-- A donor's own conditional escrow, read from the validated ledger and matched to one need.
CREATE TABLE IF NOT EXISTS charity_need_escrows (
  id UUID PRIMARY KEY,
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  escrow_owner TEXT NOT NULL CHECK (escrow_owner ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  escrow_sequence BIGINT NOT NULL CHECK (escrow_sequence BETWEEN 1 AND 4294967295),
  condition TEXT NOT NULL CHECK (condition ~ '^[0-9A-F]{78}$'),
  destination TEXT NOT NULL CHECK (destination ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  destination_tag BIGINT CHECK (destination_tag IS NULL OR destination_tag BETWEEN 0 AND 4294967295),
  amount_drops NUMERIC(18, 0) NOT NULL CHECK (amount_drops > 0),
  cancel_after BIGINT NOT NULL CHECK (cancel_after BETWEEN 0 AND 4294967295),
  finish_after BIGINT CHECK (finish_after IS NULL OR finish_after BETWEEN 0 AND 4294967295),
  create_tx_hash TEXT NOT NULL CHECK (create_tx_hash ~ '^[0-9A-F]{64}$'),
  status TEXT NOT NULL DEFAULT 'funded' CHECK (status IN ('funded', 'released', 'refunded')),
  close_tx_hash TEXT CHECK (close_tx_hash IS NULL OR close_tx_hash ~ '^[0-9A-F]{64}$'),
  released_with_confirmed_proof BOOLEAN,
  closed_at TIMESTAMPTZ,
  linked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (escrow_owner, escrow_sequence)
);
-- At most one live (funded or released) gift per need: the amount is the whole need.
CREATE UNIQUE INDEX IF NOT EXISTS charity_need_escrows_one_live_idx
  ON charity_need_escrows (need_id) WHERE status IN ('funded', 'released');

-- Tier 2 proof of delivery: the evidence bundle (fingerprints), the vendor's signed
-- statement, and the charity's signed decision. release_package holds an UNSIGNED
-- EscrowFinish with a hash-only memo, never a fulfillment.
CREATE TABLE IF NOT EXISTS charity_delivery_proofs (
  id UUID PRIMARY KEY,
  escrow_id UUID NOT NULL REFERENCES charity_need_escrows(id),
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  status TEXT NOT NULL CHECK (status IN ('awaiting_vendor', 'pending', 'confirmed', 'disputed', 'expired', 'abandoned')),
  bundle JSONB NOT NULL,
  bundle_hash TEXT NOT NULL UNIQUE CHECK (bundle_hash ~ '^[0-9a-f]{64}$'),
  receiver_address TEXT NOT NULL CHECK (receiver_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  vendor_statement TEXT NOT NULL CHECK (char_length(vendor_statement) <= 900),
  vendor_signature JSONB,
  expires_at TIMESTAMPTZ NOT NULL,
  submitted_at TIMESTAMPTZ,
  decision_statement TEXT CHECK (decision_statement IS NULL OR char_length(decision_statement) <= 900),
  decision_signature JSONB,
  decided_at TIMESTAMPTZ,
  decided_by TEXT CHECK (decided_by IS NULL OR decided_by ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  dispute_reason TEXT CHECK (dispute_reason IS NULL OR dispute_reason IN
    ('not_delivered', 'incomplete', 'wrong_items', 'damaged', 'not_as_invoiced', 'other')),
  release_package JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS charity_delivery_proofs_escrow_idx ON charity_delivery_proofs (escrow_id, created_at);
-- One live proof per gift; a dispute freezes the gift (no new proof while it stands).
CREATE UNIQUE INDEX IF NOT EXISTS charity_delivery_proofs_one_live_idx
  ON charity_delivery_proofs (escrow_id) WHERE status IN ('pending', 'confirmed', 'disputed');

-- Pending signature requests (vendor statement, charity confirm or dispute). The browser
-- holds a random secret; only its SHA-256 is stored. Single use, ten minutes.
CREATE TABLE IF NOT EXISTS charity_signature_requests (
  id UUID PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('vendor_proof', 'charity_confirm', 'charity_dispute')),
  proof_id UUID NOT NULL REFERENCES charity_delivery_proofs(id),
  application_id UUID REFERENCES applications(id),
  signer_address TEXT NOT NULL CHECK (signer_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  secret_hash TEXT NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
  statement TEXT NOT NULL CHECK (char_length(statement) <= 900),
  dispute_reason TEXT,
  payload_uuid UUID,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('signed', 'rejected', 'expired', 'invalid', 'refused'))
);
CREATE INDEX IF NOT EXISTS charity_signature_requests_expires_idx ON charity_signature_requests (expires_at);

-- Audit trail: one event per step, with hash-only details.
-- Constraint lookups are scoped to the table (conrelid): names are unique only per table,
-- and another schema in the same database may already hold the newer constraint.
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
       AND pg_get_constraintdef(oid) LIKE '%delivery_confirmed%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published',
        'escrow_linked', 'proof_submitted', 'proof_expired', 'delivery_confirmed',
        'delivery_disputed', 'released', 'refunded'));
  END IF;
END $$;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_actor_method_check'
       AND pg_get_constraintdef(oid) LIKE '%ledger%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_actor_method_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_actor_method_check
      CHECK (actor_method IN ('wallet', 'email', 'ledger'));
  END IF;
END $$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_events'::regclass AND attname = 'details' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_events ADD COLUMN IF NOT EXISTS details JSONB;
  END IF;
END
$guard$;
