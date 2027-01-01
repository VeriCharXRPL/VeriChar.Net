-- Xaman sign requests that must survive a restart or a second server instance, and keep
-- their final outcome so a retry gets the same answer (a decline stays "declined").
--
-- 1. Release key registration through Xaman (vendor.html and the charity portal). These
--    requests used to live only in process memory, and a decline deleted them, so the
--    mobile retry 800 ms later saw "expired", and a deploy during the 10-minute window
--    lost a signature the party had already given.
--    Holds public data only: the need, the role, the public release key, the key statement
--    and its text, the Xaman payload UUID, a SHA-256 of the request secret, and the outcome.
-- 2. Donor refund (EscrowCancel) through Xaman. The server keeps the payload UUID so the
--    donate page can ask the server what Xaman says, instead of trusting the WebSocket.
--
-- Numbered 047 because #134 holds 042-046. If another change lands 047 first, renumber.
-- Idempotent: every statement can run again on each boot.

CREATE TABLE IF NOT EXISTS release_key_xaman_requests (
  id UUID PRIMARY KEY,
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  role TEXT NOT NULL CHECK (role IN ('vendor', 'charity')),
  statement JSONB NOT NULL CHECK (jsonb_typeof(statement) = 'object'),
  message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 4096),
  public_key_jwk JSONB NOT NULL CHECK (jsonb_typeof(public_key_jwk) = 'object' AND NOT (public_key_jwk ? 'd')),
  ml_kem_public_key TEXT,
  key_protection TEXT NOT NULL,
  payload_uuid UUID NOT NULL,
  secret_hash BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  outcome_reason TEXT,
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('registered', 'declined', 'expired', 'invalid', 'wrong_wallet')),
  consumed_at TIMESTAMPTZ,
  CHECK ((outcome IS NULL) = (consumed_at IS NULL))
);
CREATE INDEX IF NOT EXISTS release_key_xaman_requests_expires_idx ON release_key_xaman_requests (expires_at);

CREATE TABLE IF NOT EXISTS donor_refund_xaman_requests (
  id UUID PRIMARY KEY,
  escrow_id UUID NOT NULL REFERENCES charity_need_escrows(id),
  payload_uuid UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS donor_refund_xaman_requests_expires_idx ON donor_refund_xaman_requests (expires_at);

-- The validated ledger when finish first saw a signed Xaman EscrowCreate whose blob has no
-- LastLedgerSequence. Written once, so a restart or a second server keeps the same cutoff.
ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS ledger_wait_started BIGINT
  CHECK (ledger_wait_started IS NULL OR ledger_wait_started BETWEEN 1 AND 4294967295);
