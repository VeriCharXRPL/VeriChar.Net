-- Migration 029: Rollover double-finish guard + duplicate invoice/evidence SHA-256 uniqueness guard.
-- 1. Link rollover replacement donor_gift_requests to the original escrow and track superseded release kits
--    so a vendor cannot finish both the original escrow and the rollover escrow during the overlap window.
-- 2. Track submitted delivery evidence SHA-256 fingerprints so the same receipt/invoice cannot be reused
--    across two different escrows/deliveries.

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'rolled_over_from_escrow_id' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'superseded_by_escrow_id' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'superseded_at' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests
      ADD COLUMN IF NOT EXISTS rolled_over_from_escrow_id UUID,
      ADD COLUMN IF NOT EXISTS superseded_by_escrow_id UUID,
      ADD COLUMN IF NOT EXISTS superseded_at TIMESTAMPTZ;
  END IF;
END
$guard$;

CREATE INDEX IF NOT EXISTS donor_gift_requests_superseded_idx
  ON donor_gift_requests (escrow_id)
  WHERE superseded_by_escrow_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS delivery_evidence_hashes (
  sha256 CHAR(64) PRIMARY KEY,
  escrow_id UUID NOT NULL REFERENCES charity_need_escrows(id) ON DELETE CASCADE,
  proof_id UUID NOT NULL REFERENCES charity_delivery_proofs(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS delivery_evidence_hashes_escrow_idx
  ON delivery_evidence_hashes (escrow_id);
