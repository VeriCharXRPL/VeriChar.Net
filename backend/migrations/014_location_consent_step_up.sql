-- December 2026 (Testnet). Idempotent.
--
-- 1. Mandatory GPS / photo-metadata consent for delivery proofs (vendor) and delivery
--    confirmations (charity receipt), deliveryLocation.js. The coordinates, accuracy, capture
--    time and photo-metadata hash are stored ONLY as AES-256-GCM ciphertext under the
--    deployment's APPLICATION_DATA_KEY, in this table, never in the proof bundle, a statement,
--    a memo, or the ledger; no public, need, charity, donor, or shelter endpoint reads it. The
--    consent version and time stay readable as the consent record.
-- 2. Step-up for the charity's release confirmation: the time an account session last proved
--    the passcode and the second factor (accountSecurityApi.js); the charity confirmation and
--    the charity-half step require it to be recent.

CREATE TABLE IF NOT EXISTS delivery_location_evidence (
  id UUID PRIMARY KEY,
  proof_id UUID NOT NULL REFERENCES charity_delivery_proofs(id),
  signature_request_id UUID,
  role TEXT NOT NULL CHECK (role IN ('vendor', 'charity')),
  consent_version TEXT NOT NULL CHECK (consent_version = 'verichar/location-photo-consent/v1'),
  consent_accepted_at TIMESTAMPTZ NOT NULL,
  sealed_data BYTEA NOT NULL,
  sealed_nonce BYTEA NOT NULL CHECK (octet_length(sealed_nonce) = 12),
  sealed_auth_tag BYTEA NOT NULL CHECK (octet_length(sealed_auth_tag) = 16),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS delivery_location_evidence_proof_idx ON delivery_location_evidence (proof_id);

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'stepped_up_at' AND NOT attisdropped) THEN
    ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS stepped_up_at TIMESTAMPTZ;
  END IF;
END
$guard$;
