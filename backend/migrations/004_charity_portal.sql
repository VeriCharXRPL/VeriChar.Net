-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Charity Portal (Testnet): wallet sign-in sessions and itemized need listings.
-- VeriChar stores listings only. No funds, keys, seeds, or signatures are stored.

-- HMAC-SHA256 link between a charity application's encrypted EIN and XRPL account
-- (charityPortal.js). Reveals neither value without the deployment key.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'wallet_link_hash' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS wallet_link_hash TEXT
      CHECK (wallet_link_hash IS NULL OR wallet_link_hash ~ '^[0-9a-f]{64}$');
  END IF;
END
$guard$;
CREATE INDEX IF NOT EXISTS applications_wallet_link_hash_idx
  ON applications (wallet_link_hash) WHERE wallet_link_hash IS NOT NULL;

-- Sessions store only the SHA-256 of the random bearer token.
CREATE TABLE IF NOT EXISTS charity_sessions (
  token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  application_id UUID NOT NULL REFERENCES applications(id),
  xrpl_account TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS charity_sessions_expires_at_idx ON charity_sessions (expires_at);

CREATE TABLE IF NOT EXISTS charity_needs (
  id UUID PRIMARY KEY,
  application_id UUID NOT NULL REFERENCES applications(id),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'withdrawn')),
  item TEXT NOT NULL CHECK (char_length(item) BETWEEN 1 AND 120),
  quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 1000000),
  unit_price_drops NUMERIC(18, 0) NOT NULL CHECK (unit_price_drops > 0),
  total_drops NUMERIC(18, 0) NOT NULL CHECK (total_drops > 0 AND total_drops <= 100000000000000000),
  currency TEXT NOT NULL DEFAULT 'XRP' CHECK (currency IN ('XRP')),
  vendor_name TEXT NOT NULL CHECK (char_length(vendor_name) BETWEEN 1 AND 120),
  vendor_address TEXT NOT NULL CHECK (vendor_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  vendor_destination_tag BIGINT CHECK (vendor_destination_tag IS NULL OR vendor_destination_tag BETWEEN 0 AND 4294967295),
  description TEXT NOT NULL CHECK (char_length(description) BETWEEN 1 AND 1000),
  listing_expires_at TIMESTAMPTZ NOT NULL,
  cancel_after_days INTEGER NOT NULL CHECK (cancel_after_days BETWEEN 1 AND 365),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  withdrawn_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS charity_needs_application_idx ON charity_needs (application_id, created_at);
CREATE INDEX IF NOT EXISTS charity_needs_public_idx ON charity_needs (status, listing_expires_at);

-- Append-only history of each listing (who changed it is the signed-in XRPL account).
CREATE TABLE IF NOT EXISTS charity_need_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  action TEXT NOT NULL CHECK (action IN ('created', 'updated', 'withdrawn')),
  actor_account TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS charity_need_events_need_idx ON charity_need_events (need_id, created_at);
