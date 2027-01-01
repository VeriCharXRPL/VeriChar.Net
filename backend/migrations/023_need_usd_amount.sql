-- Mobile Companion M6: the real US dollar amount of each need (Brianne's rule: dollars on every row).
--
-- charity_needs.amount_usd_cents: the dollar invoice total the charity enters for the need, in whole cents
-- (e.g. 25000 = $250.00). Rows on the web hubs and in the app show this plain dollar amount; the need's own
-- on-chain XRP total (total_drops, what a donor's EscrowCreate locks) is revealed on hover / focus (web) or
-- tap (app). VeriChar never computes one from the other with an exchange rate: both are what the charity
-- entered. NULL means no dollar amount was entered (needs made before this migration, or left blank), and
-- every surface then shows "Invoice total pending" instead of a made-up figure.
-- Idempotent: safe to run on every boot.

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'amount_usd_cents' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS amount_usd_cents BIGINT;
  END IF;
END
$guard$;

-- pg_constraint lookups are scoped to this table (conrelid): see 007.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass
                 AND conname = 'charity_needs_amount_usd_cents_check') THEN
    -- Positive, at most $100,000,000.00 (charityPortal.js MAX_USD_CENTS).
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_amount_usd_cents_check
      CHECK (amount_usd_cents IS NULL OR (amount_usd_cents > 0 AND amount_usd_cents <= 10000000000));
  END IF;
END $$;
