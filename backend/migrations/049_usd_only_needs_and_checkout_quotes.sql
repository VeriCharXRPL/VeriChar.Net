-- USD-only charity needs and checkout XRP quote audit trail.
--
-- Charities enter plain US dollar totals (amount_usd_cents); VeriChar calculates the XRP
-- escrow amount at checkout from a live rate and locks it with a server-signed quote.
-- Existing rows with stored unit_price_drops / total_drops remain valid.
-- Idempotent: safe to run on every boot.

DO $guard$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'unit_price_drops' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN unit_price_drops DROP NOT NULL;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'total_drops' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE charity_needs ALTER COLUMN total_drops DROP NOT NULL;
  END IF;
END
$guard$;

-- Replace inline NOT NULL / positive checks with nullable-safe checks plus a source-of-truth check.
DO $guard$
DECLARE
  c TEXT;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'charity_needs'::regclass
       AND contype = 'c'
       AND conname IN (
         'charity_needs_unit_price_drops_check',
         'charity_needs_total_drops_check'
       )
  LOOP
    EXECUTE format('ALTER TABLE charity_needs DROP CONSTRAINT %I', c);
  END LOOP;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_unit_price_drops_nullable_check') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_unit_price_drops_nullable_check
      CHECK (unit_price_drops IS NULL OR unit_price_drops > 0);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_total_drops_nullable_check') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_total_drops_nullable_check
      CHECK (total_drops IS NULL OR (total_drops > 0 AND total_drops <= 100000000000000000));
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_amount_source_check') THEN
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_amount_source_check
      CHECK (
        ((unit_price_drops IS NULL) = (total_drops IS NULL))
        AND (amount_usd_cents IS NOT NULL OR total_drops IS NOT NULL)
      );
  END IF;
END
$guard$;

-- Checkout quote audit columns on donor_gift_requests (rate, source, timestamp, expiry).
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'quote_id' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS quote_id UUID;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'quote_rate_usd_per_xrp' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS quote_rate_usd_per_xrp TEXT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'quote_source' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS quote_source TEXT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'quoted_at' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS quoted_at TIMESTAMPTZ;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'donor_gift_requests'::regclass AND attname = 'quote_expires_at' AND NOT attisdropped) THEN
    ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS quote_expires_at TIMESTAMPTZ;
  END IF;
END
$guard$;

-- Single-use checkout quotes: a quote_id can be consumed by at most one gift/grant request.
CREATE UNIQUE INDEX IF NOT EXISTS donor_gift_requests_quote_id_uidx
  ON donor_gift_requests (quote_id)
  WHERE quote_id IS NOT NULL;
